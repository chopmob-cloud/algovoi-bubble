"""T3: differential parser — a second implementation of the wire format, written from the spec.

The point of a differential parser is not redundancy for its own sake. It is that two independent
readings of the same format disagree exactly where the format is ambiguous, and an ambiguity is
where a signature covers one parse and a verifier performs another.

So the gate does not ask `sats_refparse` to be pretty. It asks:

- for every pinned envelope, both parsers produce the *same fields*;
- over 5 000 seeded mutations, both parsers *agree on accept or reject*, and where both accept the
  fields are equal — any disagreement is the finding, not a tolerated difference;
- `sats_refparse` is genuinely independent: it does not import `sats_core`, so it cannot inherit the
  answer. That is checked from its source, not promised in a docstring;
- the independent parser bounds its own reads: a 4 GiB length prefix and an unknown version are
  refused without allocating.
"""

import ast
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import sats_core as C  # noqa: E402
import sats_vectors as V  # noqa: E402
import sats_refparse as R  # noqa: E402


class AgreementTests(unittest.TestCase):
    def test_every_pinned_envelope_parses_to_the_same_fields(self):
        for case in V.golden():
            blob = bytes.fromhex(case["hex"])
            mine = C.decode_envelope(blob)
            theirs = R.parse(blob)
            self.assertEqual(theirs, mine, f"{case['id']}: the two parsers disagree")

    def test_five_thousand_mutations_produce_no_disagreement(self):
        report = R.differential(5000, seed=20261202)
        self.assertEqual(report["checked"], 5000, report)
        self.assertEqual(report["disagreements"], [], f"first disagreements: {report['disagreements'][:3]}")
        self.assertGreater(report["accepted"], 0, "no mutant was accepted by either parser - the sweep is not exercising the format")

    def test_differential_is_deterministic(self):
        self.assertEqual(R.differential(200, seed=7), R.differential(200, seed=7))

    def test_a_hand_built_blob_that_both_refuse(self):
        for name, blob in (("truncated", bytes.fromhex(V.golden()[0]["hex"])[:10]),
                           ("empty", b""),
                           ("version-2", bytes([2]) + bytes.fromhex(V.golden()[0]["hex"])[1:])):
            with self.assertRaises(C.SatsError, msg=name):
                C.decode_envelope(blob)
            with self.assertRaises(R.RefParseError, msg=name):
                R.parse(blob)


class IndependenceTests(unittest.TestCase):
    def test_refparse_does_not_import_the_codec_it_is_compared_against(self):
        path = os.path.join(HERE, "sats_refparse.py")
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=path)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertNotIn("sats_core", imported, "a differential parser that imports the original proves nothing")

    def test_the_parser_function_itself_never_reaches_for_the_codec(self):
        """`differential` may call the codec - that is the comparison. `parse` may not use it."""
        path = os.path.join(HERE, "sats_refparse.py")
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=path)
        parsers = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "parse"]
        self.assertEqual(len(parsers), 1, "expected exactly one top-level parse()")
        body = ast.get_source_segment(open(path, encoding="utf-8").read(), parsers[0]) or ""
        self.assertNotIn("sats_core", body, "parse() must restate the rules, not call the original")
        self.assertNotIn("__import__", body, "parse() must not reach the codec dynamically")

    def test_refparse_bounds_its_own_reads(self):
        blob = b"\x01" + (2 ** 32 - 1).to_bytes(4, "big") + b"x" * 8
        with self.assertRaises(R.RefParseError):
            R.parse(blob)


if __name__ == "__main__":
    unittest.main()
