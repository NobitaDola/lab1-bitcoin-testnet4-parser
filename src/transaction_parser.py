#!/usr/bin/env python3
"""Parse a raw Bitcoin transaction down to every individual bit."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Any

from bitcoin_parser_common import ParseRecorder, Reader, btc_to_sats, json_safe, parse_transaction


def read_hex_file(path: Path) -> bytes:
    text = "".join(path.read_text(encoding="utf-8-sig").split())
    if not text:
        raise ValueError(f"Hex file is empty: {path}")
    if len(text) % 2:
        raise ValueError("Hex text contains an odd number of characters.")
    try:
        return bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError(f"Invalid hexadecimal text in {path}: {exc}") from exc


def read_optional_text(path: Path | None) -> str:
    if path is None or not path.exists():
        return ""
    return path.read_text(encoding="utf-8-sig").strip()


def load_verbose2(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_fields(path: Path, recorder: ParseRecorder, summary: dict[str, Any]) -> None:
    lines = [
        "BITCOIN TRANSACTION FIELD / BYTE / BIT-LEVEL PARSE",
        "=" * 72,
        f"TXID: {summary['txid']}",
        f"WTXID: {summary['wtxid']}",
        f"Version: {summary['version']}",
        f"SegWit: {summary['segwit']}",
        f"Inputs: {summary['input_count']}",
        f"Outputs: {summary['output_count']}",
        f"Locktime: {summary['locktime']}",
        f"Size: {summary['size']} bytes",
        f"Base size: {summary['base_size']} bytes",
        f"Witness size: {summary['witness_size']} bytes",
        f"Weight: {summary['weight']}",
        f"Virtual size: {summary['vsize']} vB",
        f"Mapped bits: {summary['verification']['mapped_bit_count']}",
        "",
        "FIELDS",
        "-" * 72,
    ]
    for field in recorder.fields:
        lines.extend([
            f"[{field.start:06d}-{field.end:06d}] [0x{field.start:06x}-0x{field.end:06x}] {field.name}",
            f"  raw: {field.raw_hex}",
            f"  value: {field.value}",
            f"  endian/encoding: {field.endian}",
            f"  explanation: {field.description}",
            "",
        ])
    lines.extend(["INPUTS", "-" * 72])
    for tx_input in summary["inputs"]:
        lines.extend([
            f"Input #{tx_input['index']}",
            f"  Previous TXID: {tx_input['previous_txid']}",
            f"  Previous VOUT: {tx_input['previous_vout']}",
            f"  scriptSig length: {tx_input['script_sig_length']}",
            f"  scriptSig hex: {tx_input['script_sig_hex']}",
            f"  scriptSig asm: {tx_input['script_sig_asm']}",
            f"  Sequence: {tx_input['sequence']}",
            f"  Witness items: {len(tx_input['witness'])}",
            "",
        ])
        analysis = tx_input.get("script_sig_analysis")
        if analysis:
            der = analysis["der_signature"]
            lines.extend([
                "  P2PKH scriptSig analysis:",
                f"    DER valid: {der['strict_der_valid']}",
                f"    R ({der.get('r_length', 0)} bytes): {der.get('r_hex', '')}",
                f"    S ({der.get('s_length', 0)} bytes): {der.get('s_hex', '')}",
                f"    Low-S: {der.get('s_is_low', False)}",
                f"    Sighash: 0x{der['sighash_type_hex']} ({der['sighash_type_name']})",
                f"    Public key: {analysis['public_key_format']}, {analysis['public_key_length']} bytes",
                "",
            ])
    lines.extend(["OUTPUTS", "-" * 72])
    for output in summary["outputs"]:
        lines.extend([
            f"Output #{output['index']}",
            f"  Value: {output['value_satoshis']} sat ({output['value_btc']} BTC)",
            f"  scriptPubKey length: {output['script_pubkey_length']}",
            f"  scriptPubKey hex: {output['script_pubkey_hex']}",
            f"  scriptPubKey asm: {output['script_pubkey_asm']}",
            f"  Type: {output['script_type']}",
            f"  Address: {output['address']}",
            "",
        ])
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("hex_file", type=Path)
    parser.add_argument("--output-dir", type=Path, default=Path("output"))
    parser.add_argument("--expected-txid-file", type=Path, default=None)
    parser.add_argument("--verbose2-json", type=Path, default=None)
    parser.add_argument("--network", choices=("mainnet", "testnet3", "testnet4"), default="testnet4")
    args = parser.parse_args()

    output_dir = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    expected_txid_file = args.expected_txid_file
    if expected_txid_file is None:
        candidate = args.hex_file.parent / "txid.txt"
        expected_txid_file = candidate if candidate.exists() else None

    raw = read_hex_file(args.hex_file)
    recorder = ParseRecorder()
    reader = Reader(raw, recorder)
    tx = parse_transaction(reader, network=args.network)

    bit_rows = list(recorder.iter_bit_rows(len(raw)))
    bit_mapping_complete = (
        len(bit_rows) == len(raw) * 8
        and all(row["global_bit_offset"] == index for index, row in enumerate(bit_rows))
        and all(
            "".join(str(item["bit_value"]) for item in bit_rows[offset * 8:(offset + 1) * 8])
            == recorder.byte_rows[offset]["bits"]
            for offset in range(len(raw))
        )
    )
    signature_details = [
        {"input_index": tx_input["index"], **tx_input["script_sig_analysis"]}
        for tx_input in tx["inputs"]
        if tx_input.get("script_sig_analysis") is not None
    ]
    der_signatures_valid = all(
        item["der_signature"]["strict_der_valid"]
        and item["public_key_format"] in ("compressed", "uncompressed")
        for item in signature_details
    )

    all_bytes_consumed = reader.pos == len(raw)
    expected_txid = read_optional_text(expected_txid_file).lower()
    txid_matches = not expected_txid or tx["txid"].lower() == expected_txid
    verification: dict[str, Any] = {
        "all_bytes_consumed": all_bytes_consumed,
        "consumed_bytes": reader.pos,
        "total_bytes": len(raw),
        "computed_txid": tx["txid"],
        "computed_wtxid": tx["wtxid"],
        "expected_txid": expected_txid,
        "txid_matches_expected": txid_matches,
        "input_count": tx["input_count"],
        "output_count": tx["output_count"],
        "size_equals_raw_length": tx["size"] == len(raw),
        "non_segwit_txid_equals_wtxid": True if tx["segwit"] else tx["txid"] == tx["wtxid"],
        "mapped_bit_count": len(bit_rows),
        "expected_bit_count": len(raw) * 8,
        "bit_mapping_complete": bit_mapping_complete,
        "p2pkh_script_sig_count": len(signature_details),
        "all_recognized_der_signatures_valid": der_signatures_valid,
    }

    verbose2 = load_verbose2(args.verbose2_json)
    if verbose2 is not None:
        input_total = sum(
            btc_to_sats(vin["prevout"]["value"])
            for vin in verbose2.get("vin", [])
            if "prevout" in vin
        )
        output_total = sum(btc_to_sats(vout["value"]) for vout in verbose2.get("vout", []))
        calculated_fee = input_total - output_total
        core_fee = btc_to_sats(verbose2.get("fee", 0))
        verification.update({
            "input_total_satoshis": input_total,
            "output_total_satoshis": output_total,
            "calculated_fee_satoshis": calculated_fee,
            "bitcoin_core_fee_satoshis": core_fee,
            "fee_matches_bitcoin_core": calculated_fee == core_fee,
        })

    summary = json_safe(tx)
    summary["verification"] = verification
    (output_dir / "transaction_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (output_dir / "transaction_signature_details.json").write_text(
        json.dumps(signature_details, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    write_fields(output_dir / "transaction_fields.txt", recorder, summary)

    with (output_dir / "transaction_byte_map.csv").open("w", newline="", encoding="utf-8-sig") as handle:
        fieldnames = [
            "offset_dec", "offset_hex", "byte_hex", "bits", "field",
            "byte_index_in_field", "field_length", "endian", "value", "explanation",
        ]
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for offset in range(len(raw)):
            writer.writerow(recorder.byte_rows[offset])

    with (output_dir / "transaction_bit_map.csv").open("w", newline="", encoding="utf-8-sig") as handle:
        fieldnames = [
            "global_bit_offset", "global_bit_offset_hex", "byte_offset_dec",
            "byte_offset_hex", "byte_hex", "bit_index_msb", "bit_position_lsb",
            "bit_value", "field", "byte_index_in_field", "field_length",
            "endian", "field_value", "explanation",
        ]
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(bit_rows)

    with (output_dir / "transaction_scripts.csv").open("w", newline="", encoding="utf-8-sig") as handle:
        fieldnames = [
            "script_name", "script_offset", "absolute_offset", "operation_length",
            "operation_hex", "opcode_hex", "opcode_name", "length_bytes_hex",
            "pushed_data_length", "pushed_data_hex", "meaning",
        ]
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(recorder.script_ops)

    lines = [
        "========== Transaction Parser ==========",
        f"Raw bytes              : {len(raw)}",
        f"Consumed bytes         : {reader.pos}",
        f"TXID                    : {tx['txid']}",
        f"WTXID                   : {tx['wtxid']}",
        f"Version                 : {tx['version']}",
        f"SegWit                  : {tx['segwit']}",
        f"Inputs                  : {tx['input_count']}",
        f"Outputs                 : {tx['output_count']}",
        f"Size / vsize / weight   : {tx['size']} / {tx['vsize']} / {tx['weight']}",
        f"Mapped bits             : {len(bit_rows)} / {len(raw) * 8}",
        f"[{'PASS' if all_bytes_consumed else 'FAIL'}] Parsed all transaction bytes",
        f"[{'PASS' if txid_matches else 'FAIL'}] Computed TXID matches expected TXID",
        f"[{'PASS' if verification['size_equals_raw_length'] else 'FAIL'}] Decoded size matches raw length",
        f"[{'PASS' if verification['non_segwit_txid_equals_wtxid'] else 'FAIL'}] TXID/WTXID relationship is correct",
        f"[{'PASS' if bit_mapping_complete else 'FAIL'}] Every transaction bit is mapped exactly once",
        f"P2PKH DER signatures    : {len(signature_details)}",
        f"[{'PASS' if der_signatures_valid else 'FAIL'}] Recognized DER signatures and public keys are structurally valid",
    ]
    if verbose2 is not None:
        lines.extend([
            f"Input total             : {verification['input_total_satoshis']} sat",
            f"Output total            : {verification['output_total_satoshis']} sat",
            f"Calculated fee          : {verification['calculated_fee_satoshis']} sat",
            f"Bitcoin Core fee        : {verification['bitcoin_core_fee_satoshis']} sat",
            f"[{'PASS' if verification['fee_matches_bitcoin_core'] else 'FAIL'}] Input total - output total equals Bitcoin Core fee",
        ])
    for output in tx["outputs"]:
        lines.append(
            f"Output #{output['index']}: {output['value_satoshis']} sat, "
            f"{output['script_type']}, {output['address']}"
        )
    lines.append("========================================")
    report = "\n".join(lines)
    print(report)
    (output_dir / "transaction_parse_output.txt").write_text(report + "\n", encoding="utf-8")

    checks = [
        all_bytes_consumed,
        txid_matches,
        verification["size_equals_raw_length"],
        verification["non_segwit_txid_equals_wtxid"],
        bit_mapping_complete,
        der_signatures_valid,
        verification.get("fee_matches_bitcoin_core", True),
    ]
    return 0 if all(checks) else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        raise
