from __future__ import annotations

import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from bitcoin_parser_common import (  # noqa: E402
    ParseRecorder,
    Reader,
    parse_der_signature_with_sighash,
    parse_transaction,
)


class TransactionBitAndDerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        raw_hex = "".join((ROOT / "raw" / "transaction.hex").read_text(encoding="utf-8-sig").split())
        cls.raw = bytes.fromhex(raw_hex)
        cls.recorder = ParseRecorder()
        cls.reader = Reader(cls.raw, cls.recorder)
        cls.transaction = parse_transaction(cls.reader, network="testnet4")

    def test_every_serialized_bit_is_mapped_once(self) -> None:
        rows = list(self.recorder.iter_bit_rows(len(self.raw)))
        self.assertEqual(len(rows), 225 * 8)
        self.assertEqual([row["global_bit_offset"] for row in rows], list(range(225 * 8)))
        for byte_offset, byte_value in enumerate(self.raw):
            mapped = "".join(
                str(row["bit_value"])
                for row in rows[byte_offset * 8:(byte_offset + 1) * 8]
            )
            self.assertEqual(mapped, f"{byte_value:08b}")

    def test_p2pkh_der_signature_is_fully_decomposed(self) -> None:
        analysis = self.transaction["inputs"][0]["script_sig_analysis"]
        self.assertIsNotNone(analysis)
        assert analysis is not None
        der = analysis["der_signature"]
        self.assertTrue(der["strict_der_valid"])
        self.assertEqual(der["sequence_tag_hex"], "30")
        self.assertEqual(der["r_length"], 32)
        self.assertEqual(der["s_length"], 32)
        self.assertEqual(der["sighash_type_hex"], "01")
        self.assertEqual(der["sighash_type_name"], "SIGHASH_ALL")
        self.assertTrue(der["s_is_low"])
        self.assertEqual(analysis["public_key_format"], "compressed")
        self.assertEqual(analysis["public_key_length"], 33)

    def test_non_minimal_der_integer_is_rejected(self) -> None:
        malformed = bytes.fromhex("30070202000102010101")
        result = parse_der_signature_with_sighash(malformed)
        self.assertFalse(result["strict_der_valid"])
        self.assertIn("R is not a minimally encoded positive DER integer.", result["errors"])


if __name__ == "__main__":
    unittest.main()
