#!/usr/bin/env python3
"""
Coin Smith — Unit Tests (28 tests)

Coverage areas:
  - Coin selection logic (single, multi-input, max_inputs constraint)
  - Fee calculation & change handling (balance, dust, send-all)
  - PSBT structure validation (magic bytes, base64, unsigned tx)
  - RBF / locktime interaction matrix (5 matrix cases)
  - Locktime classification (none, block_height, unix_timestamp)
  - Warning generation (SEND_ALL, RBF_SIGNALING, no false positives)
  - Input validation & error handling (missing fields, bad types)
  - Mixed script type handling (P2WPKH, P2TR, P2PKH)
  - Required output fields (all 14 report fields)
  - Vbytes estimation & fee rate accuracy
"""

import json
import math
import os
import struct
import sys
import unittest
import base64

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from builder import (
    build_transaction, FixtureError, validate_fixture,
    select_coins, compute_sequence_and_locktime, classify_locktime,
    estimate_vbytes, compute_fee,
    DUST_THRESHOLD, SEQUENCE_FINAL, SEQUENCE_LOCKTIME, SEQUENCE_RBF,
)


# ─── Test Helpers ────────────────────────────────────────────────────────────

def make_utxo(txid_char, vout=0, value=100000, script_type="p2wpkh"):
    """Create a synthetic UTXO for testing."""
    txid = txid_char * 64
    spk_map = {
        "p2wpkh":      "0014" + txid_char * 40,
        "p2tr":        "5120" + txid_char * 64,
        "p2pkh":       "76a914" + txid_char * 40 + "88ac",
        "p2sh-p2wpkh": "a914" + txid_char * 40 + "87",
    }
    addr_map = {
        "p2wpkh": "bc1qtest", "p2tr": "bc1ptest",
        "p2pkh": "1test", "p2sh-p2wpkh": "3test",
    }
    return {
        "txid": txid, "vout": vout, "value_sats": value,
        "script_pubkey_hex": spk_map.get(script_type, "0014" + txid_char * 40),
        "script_type": script_type,
        "address": addr_map.get(script_type, "bc1qtest"),
    }


def make_payment(value, script_type="p2wpkh"):
    """Create a synthetic payment output for testing."""
    return {
        "address": "bc1qpayment",
        "script_pubkey_hex": "0014" + "aa" * 20,
        "script_type": script_type,
        "value_sats": value,
    }


def make_fixture(utxos, payments, fee_rate=5, change_type="p2wpkh", **kwargs):
    """Create a complete fixture dict for testing."""
    max_inputs = kwargs.pop("max_inputs", 10)
    f = {
        "network": "mainnet",
        "utxos": utxos,
        "payments": payments,
        "change": {
            "address": "bc1qchange",
            "script_pubkey_hex": "0014" + "cc" * 20,
            "script_type": change_type,
        },
        "fee_rate_sat_vb": fee_rate,
        "policy": {"max_inputs": max_inputs},
    }
    f.update(kwargs)
    return f


# ═══════════════════════════════════════════════════════════════════════════
# Tests 1–3: Coin Selection
# ═══════════════════════════════════════════════════════════════════════════

class TestCoinSelection(unittest.TestCase):
    """Verify greedy coin selection picks the right inputs."""

    def test_01_single_utxo_sufficient(self):
        """Single UTXO covers payment + fee."""
        f = make_fixture([make_utxo("a", value=100000)], [make_payment(70000)])
        r = build_transaction(f)
        self.assertTrue(r["ok"])
        self.assertEqual(len(r["selected_inputs"]), 1)
        self.assertEqual(r["selected_inputs"][0]["value_sats"], 100000)

    def test_02_multi_input_selection(self):
        """Multiple UTXOs needed to cover payment."""
        f = make_fixture(
            [make_utxo("a", value=30000), make_utxo("b", value=30000),
             make_utxo("c", value=30000)],
            [make_payment(50000)],
        )
        r = build_transaction(f)
        self.assertTrue(r["ok"])
        self.assertGreaterEqual(len(r["selected_inputs"]), 2)

    def test_03_max_inputs_enforced(self):
        """policy.max_inputs must be respected."""
        hex_chars = '0123456789abcdef'
        f = make_fixture(
            [make_utxo(hex_chars[i % 16], vout=i, value=10000) for i in range(10)],
            [make_payment(5000)], max_inputs=2,
        )
        r = build_transaction(f)
        self.assertTrue(r["ok"])
        self.assertLessEqual(len(r["selected_inputs"]), 2)


# ═══════════════════════════════════════════════════════════════════════════
# Tests 4–7: Fee Calculation & Change Handling
# ═══════════════════════════════════════════════════════════════════════════

class TestFeeAndChange(unittest.TestCase):
    """Verify fee/change logic is wallet-safe."""

    def test_04_balance_equation(self):
        """sum(inputs) == sum(outputs) + fee_sats."""
        f = make_fixture([make_utxo("a", value=100000)], [make_payment(70000)])
        r = build_transaction(f)
        inp = sum(i["value_sats"] for i in r["selected_inputs"])
        out = sum(o["value_sats"] for o in r["outputs"])
        self.assertEqual(inp, out + r["fee_sats"])

    def test_05_fee_meets_target(self):
        """Fee >= ceil(vbytes * target_rate)."""
        f = make_fixture([make_utxo("a", value=100000)], [make_payment(70000)], fee_rate=5)
        r = build_transaction(f)
        min_fee = math.ceil(r["vbytes"] * 5)
        self.assertGreaterEqual(r["fee_sats"], min_fee)

    def test_06_no_dust_outputs(self):
        """No output below dust threshold (546 sats)."""
        f = make_fixture([make_utxo("a", value=100000)], [make_payment(70000)])
        r = build_transaction(f)
        for out in r["outputs"]:
            self.assertGreaterEqual(out["value_sats"], DUST_THRESHOLD)

    def test_07_send_all_when_change_is_dust(self):
        """If change would be dust, absorb it into fee (send-all)."""
        f = make_fixture([make_utxo("a", value=10000)], [make_payment(9000)], fee_rate=5)
        r = build_transaction(f)
        self.assertTrue(r["ok"])
        self.assertIsNone(r["change_index"])
        for out in r["outputs"]:
            self.assertFalse(out["is_change"])


# ═══════════════════════════════════════════════════════════════════════════
# Tests 8–10: PSBT Structure
# ═══════════════════════════════════════════════════════════════════════════

class TestPSBTStructure(unittest.TestCase):
    """Validate BIP-174 PSBT binary structure."""

    def test_08_psbt_magic_bytes(self):
        """PSBT starts with magic: b'psbt\\xff'."""
        f = make_fixture([make_utxo("a", value=100000)], [make_payment(70000)])
        r = build_transaction(f)
        raw = base64.b64decode(r["psbt_base64"])
        self.assertEqual(raw[:5], b'psbt\xff')

    def test_09_psbt_base64_valid(self):
        """psbt_base64 is valid base64."""
        f = make_fixture([make_utxo("a", value=100000)], [make_payment(70000)])
        r = build_transaction(f)
        try:
            base64.b64decode(r["psbt_base64"])
        except Exception:
            self.fail("psbt_base64 is not valid base64")

    def test_10_psbt_has_unsigned_tx(self):
        """PSBT global map contains unsigned tx (key type 0x00)."""
        f = make_fixture([make_utxo("a", value=100000)], [make_payment(70000)])
        r = build_transaction(f)
        raw = base64.b64decode(r["psbt_base64"])
        # After magic (5 bytes): key_length=1, key_type=0x00
        self.assertEqual(raw[5], 1)   # key length = 1
        self.assertEqual(raw[6], 0)   # key type = 0x00 (unsigned tx)


# ═══════════════════════════════════════════════════════════════════════════
# Tests 11–15: RBF & Locktime Interaction Matrix
# ═══════════════════════════════════════════════════════════════════════════

class TestRBFAndLocktime(unittest.TestCase):
    """Verify all 5 rows of the RBF/locktime interaction matrix."""

    def test_11_rbf_true_no_locktime(self):
        """rbf=true, no locktime, no height → nSeq=0xFFFFFFFD, nLockTime=0."""
        seq, lt = compute_sequence_and_locktime({"rbf": True})
        self.assertEqual(seq, SEQUENCE_RBF)
        self.assertEqual(lt, 0)

    def test_12_rbf_with_locktime(self):
        """rbf=true, locktime=850000 → nSeq=0xFFFFFFFD, nLockTime=850000."""
        seq, lt = compute_sequence_and_locktime({"rbf": True, "locktime": 850000})
        self.assertEqual(seq, SEQUENCE_RBF)
        self.assertEqual(lt, 850000)

    def test_13_anti_fee_sniping(self):
        """rbf=true, current_height=860000 → nLockTime=860000 (anti-fee-sniping)."""
        seq, lt = compute_sequence_and_locktime({"rbf": True, "current_height": 860000})
        self.assertEqual(seq, SEQUENCE_RBF)
        self.assertEqual(lt, 860000)

    def test_14_locktime_no_rbf(self):
        """locktime=850000, rbf=false → nSeq=0xFFFFFFFE, nLockTime=850000."""
        seq, lt = compute_sequence_and_locktime({"rbf": False, "locktime": 850000})
        self.assertEqual(seq, SEQUENCE_LOCKTIME)
        self.assertEqual(lt, 850000)

    def test_15_no_rbf_no_locktime(self):
        """No rbf, no locktime → nSeq=0xFFFFFFFF, nLockTime=0."""
        seq, lt = compute_sequence_and_locktime({})
        self.assertEqual(seq, SEQUENCE_FINAL)
        self.assertEqual(lt, 0)


# ═══════════════════════════════════════════════════════════════════════════
# Tests 16–17: Locktime Classification
# ═══════════════════════════════════════════════════════════════════════════

class TestLocktimeClassification(unittest.TestCase):
    """Verify locktime type classification boundaries."""

    def test_16_locktime_types(self):
        """All three locktime types."""
        self.assertEqual(classify_locktime(0), "none")
        self.assertEqual(classify_locktime(850000), "block_height")
        self.assertEqual(classify_locktime(499999999), "block_height")
        self.assertEqual(classify_locktime(500000000), "unix_timestamp")
        self.assertEqual(classify_locktime(1700000000), "unix_timestamp")

    def test_17_locktime_boundary(self):
        """Exact boundary at 500,000,000."""
        self.assertEqual(classify_locktime(499999999), "block_height")
        self.assertEqual(classify_locktime(500000000), "unix_timestamp")


# ═══════════════════════════════════════════════════════════════════════════
# Tests 18–20: Warning Generation
# ═══════════════════════════════════════════════════════════════════════════

class TestWarnings(unittest.TestCase):
    """Verify warning codes are emitted correctly."""

    def test_18_send_all_warning(self):
        """SEND_ALL when no change output."""
        f = make_fixture([make_utxo("a", value=10000)], [make_payment(9000)])
        r = build_transaction(f)
        self.assertIn("SEND_ALL", [w["code"] for w in r["warnings"]])

    def test_19_rbf_warning(self):
        """RBF_SIGNALING when rbf=true."""
        f = make_fixture([make_utxo("a", value=100000)], [make_payment(70000)], rbf=True)
        r = build_transaction(f)
        self.assertIn("RBF_SIGNALING", [w["code"] for w in r["warnings"]])

    def test_20_no_false_rbf_warning(self):
        """No RBF_SIGNALING when rbf=false."""
        f = make_fixture([make_utxo("a", value=100000)], [make_payment(70000)], rbf=False)
        r = build_transaction(f)
        self.assertNotIn("RBF_SIGNALING", [w["code"] for w in r["warnings"]])


# ═══════════════════════════════════════════════════════════════════════════
# Tests 21–23: Input Validation & Error Handling
# ═══════════════════════════════════════════════════════════════════════════

class TestValidation(unittest.TestCase):
    """Verify malformed inputs produce structured errors."""

    def test_21_missing_utxos(self):
        """Missing utxos raises FixtureError."""
        with self.assertRaises(FixtureError):
            validate_fixture({
                "network": "mainnet", "payments": [], "change": {},
                "fee_rate_sat_vb": 5,
            })

    def test_22_insufficient_funds(self):
        """Insufficient funds raises FixtureError with correct code."""
        f = make_fixture([make_utxo("a", value=1000)], [make_payment(999999)])
        with self.assertRaises(FixtureError) as ctx:
            build_transaction(f)
        self.assertEqual(ctx.exception.code, "INSUFFICIENT_FUNDS")

    def test_23_invalid_fixture_type(self):
        """Non-dict fixture raises FixtureError."""
        with self.assertRaises(FixtureError):
            validate_fixture("not a dict")


# ═══════════════════════════════════════════════════════════════════════════
# Tests 24–25: Mixed Script Types
# ═══════════════════════════════════════════════════════════════════════════

class TestMixedScriptTypes(unittest.TestCase):
    """Verify correct handling of diverse script types."""

    def test_24_mixed_input_types(self):
        """P2WPKH + P2TR inputs balance correctly."""
        f = make_fixture(
            [make_utxo("a", value=30000, script_type="p2wpkh"),
             make_utxo("b", value=30000, script_type="p2tr")],
            [make_payment(40000)],
        )
        r = build_transaction(f)
        self.assertTrue(r["ok"])
        inp = sum(i["value_sats"] for i in r["selected_inputs"])
        out = sum(o["value_sats"] for o in r["outputs"])
        self.assertEqual(inp, out + r["fee_sats"])

    def test_25_p2pkh_input(self):
        """Legacy P2PKH input produces larger vbytes."""
        f = make_fixture(
            [make_utxo("a", value=120000, script_type="p2pkh")],
            [make_payment(80000)], fee_rate=4,
        )
        r = build_transaction(f)
        self.assertTrue(r["ok"])
        self.assertGreater(r["vbytes"], 150)  # P2PKH input is ~148 vbytes


# ═══════════════════════════════════════════════════════════════════════════
# Test 26: Required Fields
# ═══════════════════════════════════════════════════════════════════════════

class TestRequiredFields(unittest.TestCase):
    """Verify all 14 required output fields are present."""

    def test_26_required_fields(self):
        f = make_fixture([make_utxo("a", value=100000)], [make_payment(70000)])
        r = build_transaction(f)
        required = [
            "ok", "network", "strategy", "selected_inputs", "outputs",
            "change_index", "fee_sats", "fee_rate_sat_vb", "vbytes",
            "rbf_signaling", "locktime", "locktime_type", "psbt_base64", "warnings",
        ]
        for field in required:
            self.assertIn(field, r, f"Missing required field: {field}")


# ═══════════════════════════════════════════════════════════════════════════
# Test 27: Vbytes Estimation
# ═══════════════════════════════════════════════════════════════════════════

class TestVbytesEstimation(unittest.TestCase):
    """Verify vbytes estimation is accurate."""

    def test_27_vbytes_p2wpkh_1in_2out(self):
        """1 P2WPKH input, 2 P2WPKH outputs ≈ 140.5 vbytes."""
        inputs = [make_utxo("a", value=100000)]
        payments = [make_payment(70000)]
        vb = estimate_vbytes(inputs, payments, True, "p2wpkh")
        # 4(ver) + 1(vin) + 68(input) + 1(vout) + 31+31(outputs) + 4(lock) + 0.5(wit)
        self.assertAlmostEqual(vb, 140.5, places=1)


# ═══════════════════════════════════════════════════════════════════════════
# Test 28: Fee Rate Accuracy
# ═══════════════════════════════════════════════════════════════════════════

class TestFeeRateAccuracy(unittest.TestCase):
    """Verify reported fee rate matches actual fee/vbytes."""

    def test_28_fee_rate_accuracy(self):
        """fee_rate_sat_vb ≈ fee_sats / vbytes (±0.02)."""
        f = make_fixture([make_utxo("a", value=100000)], [make_payment(70000)], fee_rate=5)
        r = build_transaction(f)
        actual_rate = r["fee_sats"] / r["vbytes"]
        self.assertAlmostEqual(r["fee_rate_sat_vb"], actual_rate, delta=0.02)


if __name__ == "__main__":
    unittest.main(verbosity=2)
