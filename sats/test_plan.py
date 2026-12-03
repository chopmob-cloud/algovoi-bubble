"""Acceptance gate: the AI-to-AI PQC transaction/communication plan is real.

Decidable, offline, no network. Fails red when the deliverable is absent.
Checks structure, category-5 grounding, agent-native framing, nation-state
threat coverage, evidence citations, phase exit criteria, risk-register depth,
claim discipline (no "ML-KEM is broken") and an honest limits statement.

Unicode normalisation is deliberate: models emit U+2011/U+202F inside
"ML-KEM" and "FIPS 203". Exact-substring checks on raw bytes are a harness
bug, not a document defect.
"""
from __future__ import annotations

import os
import re
import unicodedata
import unittest

PLAN = "secure-transaction-plan.md"

import checkout  # noqa: E402

checkout.require_plan()   # the plan document sits beside the checkout, not in the deploy
DASHES = "\u2010\u2011\u2012\u2013\u2014\u2212"
SPACES = "\u00a0\u2009\u200a\u202f"


def _norm(s: str) -> str:
    s = unicodedata.normalize("NFKC", s)
    for d in DASHES:
        s = s.replace(d, "-")
    for sp in SPACES:
        s = s.replace(sp, " ")
    return s.replace("\r\n", "\n")


def read_plan() -> str:
    with open(PLAN, encoding="utf-8") as fh:
        return fh.read()


class PlanTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not os.path.isfile(PLAN):
            raise AssertionError(f"missing deliverable: {PLAN}")
        cls.raw = read_plan()
        cls.text = _norm(cls.raw)
        cls.low = cls.text.lower()

    def test_length(self) -> None:
        self.assertGreaterEqual(
            len(self.text), 9000,
            f"plan is only {len(self.text)} chars; a complete plan needs >= 9000",
        )

    def test_required_headings(self) -> None:
        headings = [
            r"##\s*1\.\s*Context and threat model",
            r"##\s*2\.\s*Design principles",
            r"##\s*3\.\s*Cryptographic building blocks",
            r"##\s*4\.\s*Transaction protocol",
            r"##\s*5\.\s*Communication and transport",
            r"##\s*6\.\s*Key management lifecycle",
            r"##\s*7\.\s*Implementation and side-channel hardening",
            r"##\s*8\.\s*Phased delivery plan",
            r"##\s*9\.\s*Risk register",
            r"##\s*10\.\s*What would change this plan",
            r"##\s*11\.\s*Open questions for the owner",
        ]
        for pat in headings:
            self.assertRegex(self.text, r"(?i)" + pat, f"missing required heading matching {pat!r}")

    def test_standards_grounding(self) -> None:
        required = [
            "FIPS 203", "FIPS 204", "FIPS 202",
            "HKDF", "TLS 1.3", "RFC 8446",
        ]
        for token in required:
            self.assertIn(token.lower(), self.low, f"missing standard reference: {token}")
        self.assertIn("aes-256-gcm", self.low, "missing AEAD: AES-256-GCM")
        self.assertIn("ml-kem", self.low)
        self.assertIn("ml-dsa", self.low)
        self.assertIn("hybrid", self.low)

    def test_category5_strength(self) -> None:
        self.assertTrue(
            ("category 5" in self.low) or ("category-5" in self.low),
            "plan must target NIST category 5 explicitly",
        )
        self.assertIn("ml-kem-1024", self.low, "category 5 KEM must be ML-KEM-1024")
        self.assertIn("ml-dsa-87", self.low, "category 5 signature must be ML-DSA-87")
        self.assertTrue(
            ("x448" in self.low) or ("p-384" in self.low),
            "classical half must be >=192-bit (X448 or P-384), not X25519 alone",
        )

    def test_ai_to_ai_framing(self) -> None:
        self.assertIn("agent", self.low)
        self.assertIn("attest", self.low, "plan must cover machine identity attestation")
        self.assertIn("delegat", self.low, "plan must cover scoped delegation of authority")
        self.assertTrue(
            ("machine identity" in self.low) or ("agent identity" in self.low),
            "plan must name machine/agent identity as the principal",
        )

    def test_nation_state_threat(self) -> None:
        m = re.search(r"(?im)^##\s*1\.", self.text)
        self.assertIsNotNone(m)
        sect = self.text[m.end():]
        nxt = re.search(r"(?im)^##\s*2\.", sect)
        sect = sect[:nxt.start()] if nxt else sect
        self.assertRegex(sect, r"(?i)nation[- ]state", "section 1 must name the nation-state adversary")

    def test_agent_specific_threats(self) -> None:
        self.assertRegex(
            self.low, r"prompt[- ]injection|instruction[- ]injection",
            "plan must cover prompt/instruction injection into agent actions",
        )
        self.assertIn("impersonat", self.low, "plan must cover agent impersonation")

    def test_limits_statement(self) -> None:
        self.assertIn(
            "cannot guarantee", self.low,
            "plan must state plainly that unbreakability cannot be guaranteed",
        )
        self.assertRegex(
            self.low,
            r"no\s+\*{0,2}publicly known\*{0,2}\s+attack|no known attack|defensible claim",
            "plan must state the defensible claim it can support",
        )
        self.assertTrue(
            ("standard and unmodified" in self.low)
            or ("primitive layer is standard" in self.low)
            or ("standard, unmodified" in self.low),
            "plan must say the primitive layer is standard and unmodified",
        )

    def test_ownership(self) -> None:
        self.assertIn("our own", self.low, "plan must be framed as our own construction")
        self.assertIn("suite", self.low, "plan must define a versioned suite id")
        self.assertNotIn("design a new cipher", self.low, "plan must not propose inventing a cipher")

    def test_no_homebrew_commitment(self) -> None:
        self.assertIn(
            "no new cryptographic primitive will be designed or deployed", self.low,
            "plan must contain the exact no-new-primitive sentence",
        )

    def test_claim_discipline(self) -> None:
        self.assertTrue(
            ("no public, practical break" in self.low)
            or ("no public practical break" in self.low)
            or ("not been broken" in self.low)
            or ("remains unbroken" in self.low)
            or ("no known practical break" in self.low),
            "plan must state that ML-KEM is not publicly/practically broken as of 2026-11-29",
        )
        self.assertNotIn("ml-kem is broken", self.low)
        self.assertNotIn("ml-kem has been broken", self.low)

    def test_implementation_attack_evidence(self) -> None:
        named = ["adams bridge", "keyber", "wolfssl"]
        hits = [n for n in named if n in self.low]
        self.assertGreaterEqual(
            len(hits), 2, f"plan cites only {hits}; require at least two 2026 implementation attacks"
        )
        self.assertTrue(
            ("fo comparison" in self.low) or ("ciphertext comparison" in self.low)
            or ("fujisaki" in self.low),
            "plan must address the FO ciphertext-comparison class",
        )
        numeric = [
            ("18,580" in self.text) or ("49.5" in self.text),
            "30,000" in self.text,
            "400 ciphertexts" in self.text,
            ("98.0%" in self.text) or ("98%" in self.text),
        ]
        self.assertGreaterEqual(
            sum(numeric), 2,
            "plan must carry at least two quantitative attack results from the 2026 record",
        )

    def test_phases_and_exit_criteria(self) -> None:
        for n in range(6):
            self.assertRegex(
                self.text, rf"(?i)\bphase\s*{n}\b", f"missing Phase {n} in the delivery plan"
            )
        exits = len(re.findall(r"(?i)exit criteria", self.text))
        self.assertGreaterEqual(exits, 6, f"only {exits} exit-criteria entries; need 6 (one per phase)")

    def test_risk_register_depth(self) -> None:
        m = re.search(r"(?im)^##\s*9\.\s*Risk register\s*$", self.text)
        self.assertIsNotNone(m, "risk register heading not found")
        start = m.end()
        nxt = re.search(r"(?im)^##\s*10\.", self.text[start:])
        section = self.text[start:start + nxt.start()] if nxt else self.text[start:]
        rows = [ln for ln in section.splitlines() if ln.strip().startswith("|")]
        data_rows = [r for r in rows if not re.match(r"^\s*\|[\s:|-]+\|\s*$", r)]
        self.assertGreaterEqual(
            len(data_rows) - 1, 8, f"risk table has {max(0, len(data_rows)-1)} data rows; need >= 8"
        )
        self.assertRegex(section, r"(?i)likelihood")
        self.assertRegex(section, r"(?i)impact")
        self.assertRegex(section, r"(?i)mitigation")
        self.assertRegex(section, r"(?i)revisit trigger")

    def test_change_triggers(self) -> None:
        m = re.search(r"(?im)^##\s*10\.\s*What would change this plan\s*$", self.text)
        self.assertIsNotNone(m)
        start = m.end()
        nxt = re.search(r"(?im)^##\s*11\.", self.text[start:])
        section = self.text[start:start + nxt.start()] if nxt else self.text[start:]
        self.assertRegex(section, r"(?i)parameter")
        self.assertRegex(section, r"(?i)(break|attack|estimate)")
        self.assertRegex(section, r"(?i)(change|trigger|revisit)")

    def test_owner_decisions(self) -> None:
        m = re.search(r"(?im)^##\s*11\.\s*Open questions for the owner\s*$", self.text)
        self.assertIsNotNone(m)
        section = self.text[m.end():]
        decisions = re.findall(r"(?m)^\s*(?:\d+[.)]|[-*])\s+\S", section)
        self.assertGreaterEqual(len(decisions), 5, f"only {len(decisions)} owner decisions listed; need >= 5")


if __name__ == "__main__":
    unittest.main(verbosity=1)
