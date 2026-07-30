#!/usr/bin/env python3
"""Common Bitcoin transaction/block parsing helpers.

Standard-library only. Supports legacy and SegWit transactions, byte/bit-level
maps, DER signature analysis, common script templates, TXID/WTXID calculation,
Merkle roots, and PoW targets.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from typing import Any, Iterable

SATOSHIS_PER_BTC = 100_000_000
SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def hash256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def btc_to_sats(value: Any) -> int:
    return int(round(float(str(value)) * SATOSHIS_PER_BTC))


def json_safe(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {
            key: json_safe(item)
            for key, item in value.items()
            if not str(key).startswith("_")
        }
    if isinstance(value, list):
        return [json_safe(item) for item in value]
    if isinstance(value, tuple):
        return [json_safe(item) for item in value]
    return value


@dataclass
class FieldRecord:
    start: int
    end: int
    name: str
    raw_hex: str
    value: str
    endian: str
    description: str


class ParseRecorder:
    def __init__(self) -> None:
        self.fields: list[FieldRecord] = []
        self.byte_rows: dict[int, dict[str, Any]] = {}
        self.script_ops: list[dict[str, Any]] = []

    def record(
        self,
        start: int,
        raw: bytes,
        name: str,
        value: Any = "",
        endian: str = "raw",
        description: str = "",
    ) -> None:
        end = start + len(raw) - 1
        value_text = "" if value is None else str(value)
        self.fields.append(
            FieldRecord(start, end, name, raw.hex(), value_text, endian, description)
        )
        for index, byte_value in enumerate(raw):
            absolute_offset = start + index
            self.byte_rows[absolute_offset] = {
                "offset_dec": absolute_offset,
                "offset_hex": f"0x{absolute_offset:08x}",
                "byte_hex": f"{byte_value:02x}",
                "bits": f"{byte_value:08b}",
                "field": name,
                "byte_index_in_field": index,
                "field_length": len(raw),
                "endian": endian,
                "value": value_text,
                "explanation": description,
            }

    def add_script_ops(self, rows: Iterable[dict[str, Any]]) -> None:
        self.script_ops.extend(rows)

    def iter_bit_rows(self, total_bytes: int | None = None) -> Iterable[dict[str, Any]]:
        """Yield one auditable row for every serialized bit.

        Global bit offsets advance in wire byte order. Within each byte, rows are
        emitted from the most-significant bit (index 0) to the least-significant
        bit (index 7). Multi-byte integer endianness remains a byte-order concern
        and is retained in the ``endian`` column.
        """
        if total_bytes is None:
            total_bytes = max(self.byte_rows, default=-1) + 1
        for byte_offset in range(total_bytes):
            if byte_offset not in self.byte_rows:
                raise ValueError(f"No byte-map record at offset {byte_offset}.")
            byte_row = self.byte_rows[byte_offset]
            bits = str(byte_row["bits"])
            if len(bits) != 8 or any(bit not in "01" for bit in bits):
                raise ValueError(f"Invalid bit string at byte offset {byte_offset}: {bits!r}")
            for bit_index_msb, bit_value in enumerate(bits):
                global_bit_offset = byte_offset * 8 + bit_index_msb
                yield {
                    "global_bit_offset": global_bit_offset,
                    "global_bit_offset_hex": f"0x{global_bit_offset:08x}",
                    "byte_offset_dec": byte_offset,
                    "byte_offset_hex": byte_row["offset_hex"],
                    "byte_hex": byte_row["byte_hex"],
                    "bit_index_msb": bit_index_msb,
                    "bit_position_lsb": 7 - bit_index_msb,
                    "bit_value": int(bit_value),
                    "field": byte_row["field"],
                    "byte_index_in_field": byte_row["byte_index_in_field"],
                    "field_length": byte_row["field_length"],
                    "endian": byte_row["endian"],
                    "field_value": byte_row["value"],
                    "explanation": byte_row["explanation"],
                }


class Reader:
    def __init__(self, data: bytes, recorder: ParseRecorder | None = None, start_offset: int = 0) -> None:
        self.data = data
        self.pos = start_offset
        self.recorder = recorder

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def peek(self, count: int = 1) -> bytes:
        if self.pos + count > len(self.data):
            raise ValueError(
                f"Unexpected end of data at offset {self.pos}; need {count} byte(s), "
                f"have {self.remaining()}."
            )
        return self.data[self.pos:self.pos + count]

    def read(
        self,
        count: int,
        name: str,
        value: Any = "",
        endian: str = "raw",
        description: str = "",
    ) -> bytes:
        if count < 0:
            raise ValueError(f"Negative read length for {name}: {count}")
        if self.pos + count > len(self.data):
            raise ValueError(
                f"Unexpected end of data while reading {name} at offset {self.pos}; "
                f"need {count} byte(s), have {self.remaining()}."
            )
        start = self.pos
        raw = self.data[start:start + count]
        self.pos += count
        if self.recorder is not None:
            self.recorder.record(start, raw, name, value, endian, description)
        return raw

    def read_uint_le(self, count: int, name: str, description: str = "") -> tuple[int, bytes]:
        raw = self.peek(count)
        value = int.from_bytes(raw, "little", signed=False)
        raw = self.read(count, name, value, "little", description)
        return value, raw

    def read_varint(self, name: str, description: str = "") -> tuple[int, bytes]:
        start = self.pos
        prefix = self.peek(1)[0]
        prefix_raw = self.read(
            1,
            f"{name}.prefix",
            f"0x{prefix:02x}",
            description=description or "CompactSize prefix.",
        )
        if prefix < 0xFD:
            value, raw = prefix, prefix_raw
        elif prefix == 0xFD:
            payload = self.peek(2)
            value = int.from_bytes(payload, "little")
            payload_raw = self.read(2, f"{name}.uint16", value, "little", "CompactSize 16-bit payload.")
            raw = prefix_raw + payload_raw
        elif prefix == 0xFE:
            payload = self.peek(4)
            value = int.from_bytes(payload, "little")
            payload_raw = self.read(4, f"{name}.uint32", value, "little", "CompactSize 32-bit payload.")
            raw = prefix_raw + payload_raw
        else:
            payload = self.peek(8)
            value = int.from_bytes(payload, "little")
            payload_raw = self.read(8, f"{name}.uint64", value, "little", "CompactSize 64-bit payload.")
            raw = prefix_raw + payload_raw

        if self.recorder is not None:
            self.recorder.fields.append(
                FieldRecord(start, self.pos - 1, name, raw.hex(), str(value), "CompactSize", description or "Bitcoin CompactSize integer.")
            )
        return value, raw


_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58check_encode(version: bytes, payload: bytes) -> str:
    raw = version + payload
    full = raw + hash256(raw)[:4]
    number = int.from_bytes(full, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = _B58_ALPHABET[remainder] + encoded
    leading_zeros = len(full) - len(full.lstrip(b"\x00"))
    return "1" * leading_zeros + (encoded or "1")


_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: list[int]) -> int:
    generators = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for bit, generator in enumerate(generators):
            if (top >> bit) & 1:
                checksum ^= generator
    return checksum


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]


def _convert_bits(data: bytes | list[int], from_bits: int, to_bits: int, pad: bool = True) -> list[int]:
    accumulator = 0
    bits = 0
    result: list[int] = []
    max_value = (1 << to_bits) - 1
    for value in data:
        if value < 0 or value >> from_bits:
            raise ValueError("Invalid value for bit conversion.")
        accumulator = (accumulator << from_bits) | value
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            result.append((accumulator >> bits) & max_value)
    if pad:
        if bits:
            result.append((accumulator << (to_bits - bits)) & max_value)
    elif bits >= from_bits or ((accumulator << (to_bits - bits)) & max_value):
        raise ValueError("Invalid padding in bit conversion.")
    return result


def segwit_address(hrp: str, witness_version: int, program: bytes) -> str:
    data = [witness_version] + _convert_bits(program, 8, 5, True)
    constant = 1 if witness_version == 0 else 0x2BC830A3
    values = _bech32_hrp_expand(hrp) + data + [0] * 6
    polymod = _bech32_polymod(values) ^ constant
    checksum = [(polymod >> (5 * (5 - index))) & 31 for index in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[item] for item in data + checksum)


OPCODE_NAMES: dict[int, str] = {
    0x00: "OP_0", 0x4C: "OP_PUSHDATA1", 0x4D: "OP_PUSHDATA2", 0x4E: "OP_PUSHDATA4",
    0x4F: "OP_1NEGATE", 0x51: "OP_1", 0x52: "OP_2", 0x53: "OP_3", 0x54: "OP_4",
    0x55: "OP_5", 0x56: "OP_6", 0x57: "OP_7", 0x58: "OP_8", 0x59: "OP_9",
    0x5A: "OP_10", 0x5B: "OP_11", 0x5C: "OP_12", 0x5D: "OP_13", 0x5E: "OP_14",
    0x5F: "OP_15", 0x60: "OP_16", 0x61: "OP_NOP", 0x63: "OP_IF", 0x64: "OP_NOTIF",
    0x67: "OP_ELSE", 0x68: "OP_ENDIF", 0x69: "OP_VERIFY", 0x6A: "OP_RETURN",
    0x6B: "OP_TOALTSTACK", 0x6C: "OP_FROMALTSTACK", 0x73: "OP_IFDUP", 0x74: "OP_DEPTH",
    0x75: "OP_DROP", 0x76: "OP_DUP", 0x77: "OP_NIP", 0x78: "OP_OVER", 0x79: "OP_PICK",
    0x7A: "OP_ROLL", 0x7B: "OP_ROT", 0x7C: "OP_SWAP", 0x7D: "OP_TUCK", 0x82: "OP_SIZE",
    0x87: "OP_EQUAL", 0x88: "OP_EQUALVERIFY", 0x93: "OP_ADD", 0x94: "OP_SUB",
    0x9A: "OP_BOOLAND", 0x9B: "OP_BOOLOR", 0x9C: "OP_NUMEQUAL", 0x9D: "OP_NUMEQUALVERIFY",
    0xA6: "OP_RIPEMD160", 0xA7: "OP_SHA1", 0xA8: "OP_SHA256", 0xA9: "OP_HASH160",
    0xAA: "OP_HASH256", 0xAB: "OP_CODESEPARATOR", 0xAC: "OP_CHECKSIG",
    0xAD: "OP_CHECKSIGVERIFY", 0xAE: "OP_CHECKMULTISIG", 0xAF: "OP_CHECKMULTISIGVERIFY",
    0xB1: "OP_CHECKLOCKTIMEVERIFY", 0xB2: "OP_CHECKSEQUENCEVERIFY",
}


def disassemble_script(script: bytes, absolute_start: int, script_name: str) -> tuple[str, list[dict[str, Any]]]:
    """Best-effort Script disassembly.

    Malformed or intentionally arbitrary scripts (especially coinbase scriptSig)
    are recorded instead of aborting the whole block parse.
    """
    cursor = 0
    tokens: list[str] = []
    rows: list[dict[str, Any]] = []
    while cursor < len(script):
        operation_start = cursor
        opcode = script[cursor]
        cursor += 1
        opcode_name = OPCODE_NAMES.get(opcode, f"OP_UNKNOWN_{opcode:02x}")
        pushed_data = b""
        length_bytes = b""
        declared_length: int | None = None
        malformed = False

        if 1 <= opcode <= 0x4B:
            declared_length = opcode
            opcode_name = f"PUSH_{declared_length}"
        elif opcode == 0x4C:
            length_bytes = script[cursor:cursor + 1]
            if len(length_bytes) != 1:
                malformed = True
            else:
                cursor += 1
                declared_length = int.from_bytes(length_bytes, "little")
        elif opcode == 0x4D:
            length_bytes = script[cursor:cursor + 2]
            if len(length_bytes) != 2:
                malformed = True
            else:
                cursor += 2
                declared_length = int.from_bytes(length_bytes, "little")
        elif opcode == 0x4E:
            length_bytes = script[cursor:cursor + 4]
            if len(length_bytes) != 4:
                malformed = True
            else:
                cursor += 4
                declared_length = int.from_bytes(length_bytes, "little")

        if malformed:
            operation_raw = script[operation_start:]
            tokens.append(f"{opcode_name}[TRUNCATED]")
            rows.append({
                "script_name": script_name,
                "script_offset": operation_start,
                "absolute_offset": absolute_start + operation_start,
                "operation_length": len(operation_raw),
                "operation_hex": operation_raw.hex(),
                "opcode_hex": f"{opcode:02x}",
                "opcode_name": opcode_name,
                "length_bytes_hex": length_bytes.hex(),
                "pushed_data_length": "",
                "pushed_data_hex": "",
                "meaning": "Truncated push-length encoding; remaining bytes recorded as raw data.",
            })
            break

        if declared_length is not None:
            available = len(script) - cursor
            actual_length = min(declared_length, available)
            pushed_data = script[cursor:cursor + actual_length]
            cursor += actual_length
            if actual_length != declared_length:
                tokens.append(pushed_data.hex() + "[TRUNCATED]")
                meaning = (
                    f"Declared push of {declared_length} byte(s), but only "
                    f"{actual_length} byte(s) remain."
                )
            else:
                tokens.append(pushed_data.hex())
                meaning = f"Push {declared_length} byte(s) onto the stack."
        else:
            tokens.append(opcode_name)
            meaning = "Bitcoin Script opcode."

        operation_raw = script[operation_start:cursor]
        rows.append({
            "script_name": script_name,
            "script_offset": operation_start,
            "absolute_offset": absolute_start + operation_start,
            "operation_length": len(operation_raw),
            "operation_hex": operation_raw.hex(),
            "opcode_hex": f"{opcode:02x}",
            "opcode_name": opcode_name,
            "length_bytes_hex": length_bytes.hex(),
            "pushed_data_length": "" if declared_length is None else declared_length,
            "pushed_data_hex": pushed_data.hex(),
            "meaning": meaning,
        })
        if declared_length is not None and len(pushed_data) != declared_length:
            break
    return " ".join(tokens), rows


def _is_minimally_encoded_der_integer(raw: bytes) -> bool:
    if not raw or raw[0] & 0x80:
        return False
    return not (len(raw) > 1 and raw[0] == 0 and not (raw[1] & 0x80))


def sighash_type_name(value: int) -> str:
    base_name = {1: "SIGHASH_ALL", 2: "SIGHASH_NONE", 3: "SIGHASH_SINGLE"}.get(
        value & 0x1F, f"UNKNOWN_BASE_0x{value & 0x1F:02x}"
    )
    suffix = "|SIGHASH_ANYONECANPAY" if value & 0x80 else ""
    unknown_flags = value & ~0x9F
    if unknown_flags:
        suffix += f"|UNKNOWN_FLAGS_0x{unknown_flags:02x}"
    return base_name + suffix


def parse_der_signature_with_sighash(signature: bytes) -> dict[str, Any]:
    """Parse a Bitcoin Script ECDSA signature push, including its sighash byte.

    The result records every DER component and reports strict-encoding problems
    instead of raising, so arbitrary script data cannot abort a block parse.
    This validates serialization structure; cryptographic validity is established
    separately by script execution in Bitcoin Core/block confirmation.
    """
    result: dict[str, Any] = {
        "raw_hex": signature.hex(),
        "total_length": len(signature),
        "der_hex": signature[:-1].hex() if signature else "",
        "der_length": max(len(signature) - 1, 0),
        "sighash_type": signature[-1] if signature else None,
        "sighash_type_hex": f"{signature[-1]:02x}" if signature else "",
        "sighash_type_name": sighash_type_name(signature[-1]) if signature else "",
        "strict_der_valid": False,
        "errors": [],
    }
    errors: list[str] = result["errors"]
    if len(signature) < 9:
        errors.append("Signature push is too short for strict DER plus sighash type.")
        return result

    der = signature[:-1]
    if der[0] != 0x30:
        errors.append("DER sequence tag is not 0x30.")
        return result
    result["sequence_tag_hex"] = f"{der[0]:02x}"
    result["sequence_length"] = der[1]
    if der[1] != len(der) - 2:
        errors.append("DER sequence length does not match the encoded payload.")

    cursor = 2
    if cursor + 2 > len(der) or der[cursor] != 0x02:
        errors.append("R integer tag is missing or is not 0x02.")
        return result
    r_tag_offset = cursor
    r_length = der[cursor + 1]
    cursor += 2
    r_start = cursor
    r_end = r_start + r_length
    if r_end > len(der):
        errors.append("R integer exceeds the DER sequence boundary.")
        return result
    r_raw = der[r_start:r_end]
    cursor = r_end

    if cursor + 2 > len(der) or der[cursor] != 0x02:
        errors.append("S integer tag is missing or is not 0x02.")
        return result
    s_tag_offset = cursor
    s_length = der[cursor + 1]
    cursor += 2
    s_start = cursor
    s_end = s_start + s_length
    if s_end > len(der):
        errors.append("S integer exceeds the DER sequence boundary.")
        return result
    s_raw = der[s_start:s_end]
    cursor = s_end

    result.update({
        "r_tag_offset": r_tag_offset,
        "r_length": r_length,
        "r_data_offset": r_start,
        "r_hex": r_raw.hex(),
        "r_integer": int.from_bytes(r_raw, "big"),
        "r_minimally_encoded_positive": _is_minimally_encoded_der_integer(r_raw),
        "s_tag_offset": s_tag_offset,
        "s_length": s_length,
        "s_data_offset": s_start,
        "s_hex": s_raw.hex(),
        "s_integer": int.from_bytes(s_raw, "big"),
        "s_minimally_encoded_positive": _is_minimally_encoded_der_integer(s_raw),
        "s_is_low": int.from_bytes(s_raw, "big") <= SECP256K1_ORDER // 2,
    })
    if not result["r_minimally_encoded_positive"]:
        errors.append("R is not a minimally encoded positive DER integer.")
    if not result["s_minimally_encoded_positive"]:
        errors.append("S is not a minimally encoded positive DER integer.")
    if cursor != len(der):
        errors.append("Trailing bytes remain inside the DER sequence.")
    result["strict_der_valid"] = not errors
    return result


def analyze_p2pkh_script_sig(script_rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Recognize the standard ``<DER+sighash> <public key>`` scriptSig shape."""
    if len(script_rows) != 2 or any(row["pushed_data_length"] == "" for row in script_rows):
        return None
    signature = bytes.fromhex(str(script_rows[0]["pushed_data_hex"]))
    public_key = bytes.fromhex(str(script_rows[1]["pushed_data_hex"]))
    if not signature.startswith(b"\x30") or len(public_key) not in (33, 65):
        return None
    compressed = len(public_key) == 33 and public_key[0] in (0x02, 0x03)
    uncompressed = len(public_key) == 65 and public_key[0] == 0x04
    return {
        "recognized_as_p2pkh_script_sig": True,
        "signature_push_opcode_hex": script_rows[0]["opcode_hex"],
        "signature_push_length": len(signature),
        "der_signature": parse_der_signature_with_sighash(signature),
        "public_key_push_opcode_hex": script_rows[1]["opcode_hex"],
        "public_key_length": len(public_key),
        "public_key_hex": public_key.hex(),
        "public_key_format": "compressed" if compressed else "uncompressed" if uncompressed else "invalid",
        "public_key_prefix_hex": f"{public_key[0]:02x}" if public_key else "",
    }


def classify_script(script: bytes, network: str = "testnet4") -> dict[str, Any]:
    test_network = network.lower() != "mainnet"
    p2pkh_version = b"\x6f" if test_network else b"\x00"
    p2sh_version = b"\xc4" if test_network else b"\x05"
    hrp = "tb" if test_network else "bc"
    result: dict[str, Any] = {"type": "nonstandard", "address": "", "payload_hex": ""}
    if len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[-2:] == b"\x88\xac":
        payload = script[3:23]
        result.update(type="pubkeyhash", address=base58check_encode(p2pkh_version, payload), payload_hex=payload.hex())
    elif len(script) == 23 and script[:2] == b"\xa9\x14" and script[-1:] == b"\x87":
        payload = script[2:22]
        result.update(type="scripthash", address=base58check_encode(p2sh_version, payload), payload_hex=payload.hex())
    elif len(script) == 22 and script[:2] == b"\x00\x14":
        payload = script[2:]
        result.update(type="witness_v0_keyhash", address=segwit_address(hrp, 0, payload), payload_hex=payload.hex())
    elif len(script) == 34 and script[:2] == b"\x00\x20":
        payload = script[2:]
        result.update(type="witness_v0_scripthash", address=segwit_address(hrp, 0, payload), payload_hex=payload.hex())
    elif len(script) == 34 and script[:2] == b"\x51\x20":
        payload = script[2:]
        result.update(type="witness_v1_taproot", address=segwit_address(hrp, 1, payload), payload_hex=payload.hex())
    elif script.startswith(b"\x6a"):
        result.update(type="nulldata")
    elif len(script) in (35, 67) and script[-1:] == b"\xac" and script[0] in (33, 65):
        result.update(type="pubkey", payload_hex=script[1:-1].hex())
    return result


def extract_coinbase_height(script_sig: bytes) -> int | None:
    if not script_sig:
        return None
    first = script_sig[0]
    if not (1 <= first <= 5) or 1 + first > len(script_sig):
        return None
    return int.from_bytes(script_sig[1:1 + first], "little", signed=False)


def parse_transaction(reader: Reader, tx_index: int | None = None, network: str = "testnet4") -> dict[str, Any]:
    prefix = "transaction" if tx_index is None else f"tx[{tx_index}]"
    start = reader.pos
    version, version_raw = reader.read_uint_le(4, f"{prefix}.version", "Transaction format version.")

    is_segwit = False
    marker_raw = b""
    flag_raw = b""
    if reader.remaining() >= 2:
        marker, flag = reader.peek(2)
        if marker == 0x00 and flag != 0x00:
            is_segwit = True
            marker_raw = reader.read(1, f"{prefix}.segwit_marker", "0x00", description="SegWit marker.")
            flag_raw = reader.read(1, f"{prefix}.segwit_flag", f"0x{flag:02x}", description="SegWit flag.")

    input_count, input_count_raw = reader.read_varint(f"{prefix}.input_count", "Number of transaction inputs.")
    inputs: list[dict[str, Any]] = []
    input_raws: list[bytes] = []
    for input_index in range(input_count):
        input_start = reader.pos
        input_prefix = f"{prefix}.vin[{input_index}]"
        prev_hash_raw = reader.read(32, f"{input_prefix}.previous_txid_internal", description="Previous transaction hash in internal byte order.")
        previous_txid = prev_hash_raw[::-1].hex()
        if reader.recorder is not None:
            reader.recorder.fields.append(FieldRecord(input_start, input_start + 31, f"{input_prefix}.previous_txid", prev_hash_raw.hex(), previous_txid, "display = reverse(raw)", "Human-readable previous transaction ID."))
        previous_vout, _ = reader.read_uint_le(4, f"{input_prefix}.previous_vout", "Index of previous output.")
        script_length, _ = reader.read_varint(f"{input_prefix}.script_sig_length", "Length of unlocking script.")
        script_absolute_start = reader.pos
        script_sig = reader.read(script_length, f"{input_prefix}.script_sig", description="Unlocking script (scriptSig).")
        script_asm, script_rows = disassemble_script(script_sig, script_absolute_start, f"{input_prefix}.script_sig")
        script_sig_analysis = analyze_p2pkh_script_sig(script_rows)
        if reader.recorder is not None:
            reader.recorder.add_script_ops(script_rows)
        sequence, _ = reader.read_uint_le(4, f"{input_prefix}.sequence", "Sequence number.")
        input_end = reader.pos
        input_raws.append(reader.data[input_start:input_end])
        inputs.append({
            "index": input_index,
            "start_offset": input_start,
            "end_offset": input_end - 1,
            "previous_txid": previous_txid,
            "previous_vout": previous_vout,
            "script_sig_length": script_length,
            "script_sig_hex": script_sig.hex(),
            "script_sig_asm": script_asm,
            "script_sig_analysis": script_sig_analysis,
            "sequence": sequence,
            "witness": [],
        })

    output_count, output_count_raw = reader.read_varint(f"{prefix}.output_count", "Number of transaction outputs.")
    outputs: list[dict[str, Any]] = []
    output_raws: list[bytes] = []
    for output_index in range(output_count):
        output_start = reader.pos
        output_prefix = f"{prefix}.vout[{output_index}]"
        value_sats, _ = reader.read_uint_le(8, f"{output_prefix}.value_satoshis", "Output amount in satoshis.")
        script_length, _ = reader.read_varint(f"{output_prefix}.script_pubkey_length", "Length of locking script.")
        script_absolute_start = reader.pos
        script_pubkey = reader.read(script_length, f"{output_prefix}.script_pubkey", description="Locking script (scriptPubKey).")
        script_asm, script_rows = disassemble_script(script_pubkey, script_absolute_start, f"{output_prefix}.script_pubkey")
        if reader.recorder is not None:
            reader.recorder.add_script_ops(script_rows)
        classification = classify_script(script_pubkey, network)
        output_end = reader.pos
        output_raws.append(reader.data[output_start:output_end])
        outputs.append({
            "index": output_index,
            "start_offset": output_start,
            "end_offset": output_end - 1,
            "value_satoshis": value_sats,
            "value_btc": f"{value_sats / SATOSHIS_PER_BTC:.8f}",
            "script_pubkey_length": script_length,
            "script_pubkey_hex": script_pubkey.hex(),
            "script_pubkey_asm": script_asm,
            "script_type": classification["type"],
            "address": classification["address"],
            "payload_hex": classification["payload_hex"],
        })

    if is_segwit:
        for input_index, tx_input in enumerate(inputs):
            witness_prefix = f"{prefix}.vin[{input_index}].witness"
            item_count, _ = reader.read_varint(f"{witness_prefix}.item_count", "Witness stack item count.")
            witness_items: list[str] = []
            for item_index in range(item_count):
                item_length, _ = reader.read_varint(f"{witness_prefix}[{item_index}].length", "Witness item length.")
                item = reader.read(item_length, f"{witness_prefix}[{item_index}].data", description="Witness stack item.")
                witness_items.append(item.hex())
            tx_input["witness"] = witness_items

    locktime, locktime_raw = reader.read_uint_le(4, f"{prefix}.locktime", "Transaction lock time.")
    end = reader.pos
    full_raw = reader.data[start:end]
    base_raw = version_raw + input_count_raw + b"".join(input_raws) + output_count_raw + b"".join(output_raws) + locktime_raw
    txid_digest = hash256(base_raw)
    wtxid_digest = hash256(full_raw)
    txid = txid_digest[::-1].hex()
    wtxid = wtxid_digest[::-1].hex()
    base_size = len(base_raw)
    total_size = len(full_raw)
    witness_size = total_size - base_size
    weight = base_size * 4 + witness_size
    vsize = math.ceil(weight / 4)
    is_coinbase = len(inputs) == 1 and inputs[0]["previous_txid"] == "00" * 32 and inputs[0]["previous_vout"] == 0xFFFFFFFF
    coinbase_height = extract_coinbase_height(bytes.fromhex(inputs[0]["script_sig_hex"])) if is_coinbase else None
    return {
        "index": tx_index,
        "start_offset": start,
        "end_offset": end - 1,
        "version": version,
        "segwit": is_segwit,
        "marker_hex": marker_raw.hex(),
        "flag_hex": flag_raw.hex(),
        "input_count": input_count,
        "inputs": inputs,
        "output_count": output_count,
        "outputs": outputs,
        "locktime": locktime,
        "txid": txid,
        "wtxid": wtxid,
        "size": total_size,
        "base_size": base_size,
        "witness_size": witness_size,
        "weight": weight,
        "vsize": vsize,
        "is_coinbase": is_coinbase,
        "coinbase_height": coinbase_height,
        "total_output_satoshis": sum(output["value_satoshis"] for output in outputs),
        "_full_raw": full_raw,
        "_base_raw": base_raw,
        "_txid_digest": txid_digest,
        "_wtxid_digest": wtxid_digest,
    }


def calculate_merkle_root_internal(txid_digests: list[bytes]) -> bytes:
    if not txid_digests:
        raise ValueError("Cannot calculate a Merkle root without transactions.")
    level = list(txid_digests)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [hash256(level[index] + level[index + 1]) for index in range(0, len(level), 2)]
    return level[0]


def decode_compact_target(bits: int) -> dict[str, Any]:
    exponent = bits >> 24
    coefficient = bits & 0x007FFFFF
    negative = bool(bits & 0x00800000)
    if exponent <= 3:
        target = coefficient >> (8 * (3 - exponent))
    else:
        target = coefficient << (8 * (exponent - 3))
    if negative:
        target = -target
    difficulty_one_target = 0x00000000FFFF0000000000000000000000000000000000000000000000000000
    difficulty = difficulty_one_target / target if target and target > 0 else None
    return {
        "bits_integer": bits,
        "bits_hex": f"{bits:08x}",
        "exponent": exponent,
        "coefficient": coefficient,
        "coefficient_hex": f"{coefficient:06x}",
        "negative": negative,
        "target": target,
        "target_hex": f"{target:064x}" if target >= 0 else f"-{abs(target):064x}",
        "difficulty": difficulty,
    }
