#!/usr/bin/env python3
"""Parse a complete raw Bitcoin block and verify Merkle root and PoW."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bitcoin_parser_common import (
    FieldRecord,
    ParseRecorder,
    Reader,
    calculate_merkle_root_internal,
    decode_compact_target,
    hash256,
    json_safe,
    parse_transaction,
)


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


def write_block_header(path: Path, header: dict[str, Any], verification: dict[str, Any]) -> None:
    lines = [
        "BITCOIN BLOCK HEADER PARSE",
        "=" * 72,
        f"Raw header: {header['raw_hex']}",
        f"Header size: {header['size']} bytes",
        "",
        f"Version: {header['version']} (0x{header['version']:08x})",
        f"Previous block hash: {header['previous_block_hash']}",
        f"Merkle root: {header['merkle_root']}",
        f"Timestamp: {header['timestamp']}",
        f"UTC time: {header['utc_time']}",
        f"nBits: {header['bits_hex']}",
        f"Exponent: {header['target_details']['exponent']}",
        f"Coefficient: 0x{header['target_details']['coefficient_hex']}",
        f"Target: {header['target_details']['target_hex']}",
        f"Difficulty: {header['target_details']['difficulty']}",
        f"Nonce: {header['nonce']}",
        "",
        f"Computed block hash: {verification['computed_block_hash']}",
        f"Expected block hash: {verification['expected_block_hash']}",
        f"Block hash match: {verification['block_hash_matches_expected']}",
        f"Computed Merkle root: {verification['computed_merkle_root']}",
        f"Header Merkle root: {verification['header_merkle_root']}",
        f"Merkle root match: {verification['merkle_root_matches_header']}",
        f"Block hash integer: {verification['block_hash_integer']}",
        f"Target integer: {verification['target_integer']}",
        f"PoW condition hash <= target: {verification['pow_valid']}",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("hex_file", type=Path)
    parser.add_argument("--output-dir", type=Path, default=Path("output"))
    parser.add_argument("--expected-blockhash-file", type=Path, default=None)
    parser.add_argument("--expected-txid-file", type=Path, default=None)
    parser.add_argument("--network", choices=("mainnet", "testnet3", "testnet4"), default="testnet4")
    args = parser.parse_args()

    output_dir = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = args.hex_file.parent
    blockhash_file = args.expected_blockhash_file or (raw_dir / "blockhash.txt")
    txid_file = args.expected_txid_file or (raw_dir / "txid.txt")
    expected_block_hash = read_optional_text(blockhash_file).lower()
    expected_txid = read_optional_text(txid_file).lower()

    raw = read_hex_file(args.hex_file)
    recorder = ParseRecorder()
    reader = Reader(raw, recorder)

    version, _ = reader.read_uint_le(4, "block.header.version", "Block version and soft-fork signaling bits.")
    previous_raw = reader.read(32, "block.header.previous_block_hash_internal", description="Previous block hash in internal byte order.")
    previous_hash = previous_raw[::-1].hex()
    recorder.fields.append(FieldRecord(4, 35, "block.header.previous_block_hash", previous_raw.hex(), previous_hash, "display = reverse(raw)", "Human-readable previous block hash."))

    merkle_raw = reader.read(32, "block.header.merkle_root_internal", description="Merkle root in internal byte order.")
    merkle_root = merkle_raw[::-1].hex()
    recorder.fields.append(FieldRecord(36, 67, "block.header.merkle_root", merkle_raw.hex(), merkle_root, "display = reverse(raw)", "Human-readable transaction Merkle root."))

    timestamp, _ = reader.read_uint_le(4, "block.header.timestamp", "Unix timestamp selected by the miner.")
    bits, _ = reader.read_uint_le(4, "block.header.bits", "Compact proof-of-work target.")
    nonce, _ = reader.read_uint_le(4, "block.header.nonce", "Nonce varied by miners.")
    header_raw = raw[:reader.pos]

    transaction_count, _ = reader.read_varint("block.transaction_count", "Number of transactions in the block.")
    transactions: list[dict[str, Any]] = []
    for tx_index in range(transaction_count):
        transactions.append(parse_transaction(reader, tx_index=tx_index, network=args.network))

    all_bytes_consumed = reader.pos == len(raw)
    computed_block_hash = hash256(header_raw)[::-1].hex()
    block_hash_matches = not expected_block_hash or computed_block_hash == expected_block_hash

    merkle_internal = calculate_merkle_root_internal([tx["_txid_digest"] for tx in transactions])
    computed_merkle_root = merkle_internal[::-1].hex()
    merkle_matches = computed_merkle_root == merkle_root

    target_details = decode_compact_target(bits)
    target = target_details["target"]
    block_hash_integer = int(computed_block_hash, 16)
    pow_valid = target > 0 and not target_details["negative"] and block_hash_integer <= target

    expected_tx_index = -1
    if expected_txid:
        for index, tx in enumerate(transactions):
            if tx["txid"].lower() == expected_txid:
                expected_tx_index = index
                break
    expected_tx_found = not expected_txid or expected_tx_index >= 0

    coinbase_valid = (
        len(transactions) > 0
        and transactions[0]["is_coinbase"]
        and all(not tx["is_coinbase"] for tx in transactions[1:])
    )

    verification: dict[str, Any] = {
        "all_bytes_consumed": all_bytes_consumed,
        "consumed_bytes": reader.pos,
        "raw_block_bytes": len(raw),
        "header_bytes": len(header_raw),
        "declared_transaction_count": transaction_count,
        "parsed_transaction_count": len(transactions),
        "transaction_count_matches": transaction_count == len(transactions),
        "computed_block_hash": computed_block_hash,
        "expected_block_hash": expected_block_hash,
        "block_hash_matches_expected": block_hash_matches,
        "header_merkle_root": merkle_root,
        "computed_merkle_root": computed_merkle_root,
        "merkle_root_matches_header": merkle_matches,
        "target_hex": target_details["target_hex"],
        "target_integer": target,
        "block_hash_integer": block_hash_integer,
        "pow_valid": pow_valid,
        "coinbase_is_first_and_unique": coinbase_valid,
        "coinbase_txid": transactions[0]["txid"] if transactions else "",
        "expected_txid": expected_txid,
        "expected_tx_found": expected_tx_found,
        "expected_tx_index": expected_tx_index,
    }

    header = {
        "size": len(header_raw),
        "raw_hex": header_raw.hex(),
        "version": version,
        "previous_block_hash": previous_hash,
        "merkle_root": merkle_root,
        "timestamp": timestamp,
        "utc_time": datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat(),
        "bits": bits,
        "bits_hex": f"{bits:08x}",
        "target_details": target_details,
        "nonce": nonce,
    }

    (output_dir / "verification.json").write_text(json.dumps(verification, ensure_ascii=False, indent=2), encoding="utf-8")
    write_block_header(output_dir / "block_header.txt", header, verification)

    with (output_dir / "block_transactions.csv").open("w", newline="", encoding="utf-8-sig") as handle:
        fieldnames = [
            "tx_index", "txid", "wtxid", "start_offset", "end_offset", "size",
            "base_size", "witness_size", "weight", "vsize", "version", "segwit",
            "is_coinbase", "coinbase_height", "input_count", "output_count",
            "total_output_satoshis", "is_expected_transaction",
        ]
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for tx in transactions:
            writer.writerow({
                "tx_index": tx["index"],
                "txid": tx["txid"],
                "wtxid": tx["wtxid"],
                "start_offset": tx["start_offset"],
                "end_offset": tx["end_offset"],
                "size": tx["size"],
                "base_size": tx["base_size"],
                "witness_size": tx["witness_size"],
                "weight": tx["weight"],
                "vsize": tx["vsize"],
                "version": tx["version"],
                "segwit": tx["segwit"],
                "is_coinbase": tx["is_coinbase"],
                "coinbase_height": tx["coinbase_height"],
                "input_count": tx["input_count"],
                "output_count": tx["output_count"],
                "total_output_satoshis": tx["total_output_satoshis"],
                "is_expected_transaction": bool(expected_txid) and tx["txid"].lower() == expected_txid,
            })

    with (output_dir / "block_byte_map.csv").open("w", newline="", encoding="utf-8-sig") as handle:
        fieldnames = [
            "offset_dec", "offset_hex", "byte_hex", "bits", "field",
            "byte_index_in_field", "field_length", "endian", "value", "explanation",
        ]
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for offset in range(len(raw)):
            writer.writerow(recorder.byte_rows[offset])

    with (output_dir / "block_scripts.csv").open("w", newline="", encoding="utf-8-sig") as handle:
        fieldnames = [
            "script_name", "script_offset", "absolute_offset", "operation_length",
            "operation_hex", "opcode_hex", "opcode_name", "length_bytes_hex",
            "pushed_data_length", "pushed_data_hex", "meaning",
        ]
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(recorder.script_ops)

    coinbase = transactions[0] if transactions else {}
    witness_commitments = []
    if coinbase:
        for output in coinbase["outputs"]:
            script_hex = output["script_pubkey_hex"]
            if script_hex.startswith("6a24aa21a9ed") and len(script_hex) >= 76:
                witness_commitments.append({
                    "output_index": output["index"],
                    "script_pubkey_hex": script_hex,
                    "commitment_hex": script_hex[12:76],
                })

    coinbase_details = {
        "txid": coinbase.get("txid", ""),
        "wtxid": coinbase.get("wtxid", ""),
        "is_coinbase": coinbase.get("is_coinbase", False),
        "coinbase_height": coinbase.get("coinbase_height"),
        "input": json_safe(coinbase["inputs"][0]) if coinbase.get("inputs") else None,
        "outputs": json_safe(coinbase.get("outputs", [])),
        "total_output_satoshis": coinbase.get("total_output_satoshis", 0),
        "witness_commitments": witness_commitments,
    }
    (output_dir / "coinbase_details.json").write_text(json.dumps(coinbase_details, ensure_ascii=False, indent=2), encoding="utf-8")

    block_summary = {
        "header": header,
        "transaction_count": transaction_count,
        "transactions": [json_safe(tx) for tx in transactions],
        "verification": verification,
    }
    (output_dir / "block_summary.json").write_text(json.dumps(block_summary, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "========== Block Parser ==========",
        f"Raw block bytes         : {len(raw)}",
        f"Consumed bytes          : {reader.pos}",
        f"Header bytes            : {len(header_raw)}",
        f"Transactions declared   : {transaction_count}",
        f"Transactions parsed     : {len(transactions)}",
        f"Computed block hash     : {computed_block_hash}",
        f"Expected block hash     : {expected_block_hash}",
        f"Header Merkle root      : {merkle_root}",
        f"Computed Merkle root    : {computed_merkle_root}",
        f"nBits                   : {bits:08x}",
        f"Target                  : {target_details['target_hex']}",
        f"Nonce                   : {nonce}",
        f"Coinbase TXID           : {verification['coinbase_txid']}",
        f"Expected TX index       : {expected_tx_index}",
        f"[{'PASS' if all_bytes_consumed else 'FAIL'}] Parsed all block bytes",
        f"[{'PASS' if transaction_count == len(transactions) else 'FAIL'}] Transaction count matches",
        f"[{'PASS' if block_hash_matches else 'FAIL'}] Computed block hash matches",
        f"[{'PASS' if merkle_matches else 'FAIL'}] Computed Merkle root matches",
        f"[{'PASS' if pow_valid else 'FAIL'}] Block hash <= target",
        f"[{'PASS' if coinbase_valid else 'FAIL'}] Coinbase is transaction 0 and unique",
        f"[{'PASS' if expected_tx_found else 'FAIL'}] Expected transaction found",
        "==================================",
    ]
    report = "\n".join(lines)
    print(report)
    (output_dir / "block_parse_output.txt").write_text(report + "\n", encoding="utf-8")

    success = all([
        all_bytes_consumed,
        transaction_count == len(transactions),
        block_hash_matches,
        merkle_matches,
        pow_valid,
        coinbase_valid,
        expected_tx_found,
    ])
    return 0 if success else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        raise
