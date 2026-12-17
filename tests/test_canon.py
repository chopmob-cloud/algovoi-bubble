# SPDX-License-Identifier: Apache-2.0
"""Gate for E3: one strict encoder, matching the bytes already in the archive.

The hash chain and the signatures cover `json.dumps(obj, sort_keys=True)` output. That encoding is
permissive: `json.loads` accepts duplicate keys (last wins), `NaN`/`Infinity`, and escaped/literal
spellings of the same string. So two texts can parse to one value and hash differently — an attacker
rewrites a signed artefact without changing what the verifier believes it read.

The new module `sats_canon.py` must be strict on the way **in** and byte-identical on the way **out**
to what the archive already holds:

    class CanonError(ValueError)
    def dumps(obj) -> str             # == json.dumps(obj, sort_keys=True); no trailing newline
    def loads(text: str) -> object    # strict: no duplicate keys, no NaN/Inf, no lone surrogates,
                                      # top level must be an object
    def canonical_bytes(obj) -> bytes # dumps(obj).encode("utf-8")
    def roundtrips(text: str) -> bool # True iff loads(text) succeeds and dumps() reproduces text

Output form is exactly the archive's: sorted keys, `", "` and `": "` separators, `ensure_ascii`
escaping (so `café` is written `caf\u00e9`). Changing that layout would invalidate every existing
block hash, which is why it is pinned here.
"""

from __future__ import annotations

import json
import unittest

import sats_canon as C


class CanonicalisationTests(unittest.TestCase):
    # ---- the contract -------------------------------------------------------------------
    def test_key_order_is_irrelevant(self):
        self.assertEqual(C.dumps({"b": 1, "a": 2}), C.dumps({"a": 2, "b": 1}))

    def test_output_matches_the_archive_encoding(self):
        self.assertEqual(C.dumps({"a": 1, "b": [1, 2], "c": None}), '{"a": 1, "b": [1, 2], "c": null}')
        self.assertNotIn("\n", C.dumps({"a": 1}))
        self.assertEqual(C.canonical_bytes({"a": 1}), b'{"a": 1}')

    def test_nested_structures_sort_at_every_level(self):
        obj = {"z": {"y": 1, "x": [{"b": 1, "a": 2}]}, "a": True}
        self.assertEqual(C.dumps(obj), '{"a": true, "z": {"x": [{"a": 2, "b": 1}], "y": 1}}')

    def test_real_block_shape_roundtrips(self):
        block = {"artifact_path": "secure-transaction-plan.md", "gate_rc": 0, "index": 0,
                 "model_id": "fixture", "residual_risk": 0.01, "stage": "plan"}
        text = C.dumps(block)
        self.assertIn('"residual_risk": 0.01', text)
        self.assertTrue(C.roundtrips(text))
        self.assertEqual(C.loads(text), block)

    # ---- ambiguity refused on the way in ------------------------------------------------
    def test_duplicate_keys_are_refused(self):
        with self.assertRaises(C.CanonError):
            C.loads('{"a": 1, "a": 2}')

    def test_nan_and_infinity_are_refused(self):
        for bad in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}'):
            with self.assertRaises(C.CanonError, msg=f"accepted {bad}"):
                C.loads(bad)
        for bad in ('{"a": 1e999}', '{"a": -1e999}'):
            with self.assertRaises(C.CanonError, msg=f"accepted overflow {bad}"):
                C.loads(bad)
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(C.CanonError, msg=f"dumped {value}"):
                C.dumps({"a": value})

    def test_escaping_variants_do_not_diverge(self):
        """`caf\\u00e9` is canonical; the literal form parses the same but is not canonical, so a
        verifier can tell the two apart instead of accepting either."""
        escaped = '{"a": "caf\\u00e9"}'
        literal = '{"a": "caf\u00e9"}'
        self.assertEqual(C.loads(escaped), C.loads(literal))
        self.assertTrue(C.roundtrips(escaped))
        self.assertFalse(C.roundtrips(literal), "a non-canonical spelling was accepted")

    def test_lone_surrogate_is_refused(self):
        with self.assertRaises(C.CanonError):
            C.loads('{"a": "\\ud800"}')

    def test_lone_surrogate_in_a_key_is_refused(self):
        with self.assertRaises(C.CanonError):
            C.loads('{"\\ud800": 1}')
        with self.assertRaises(C.CanonError):
            C.dumps({chr(0xD800): 1})
        with self.assertRaises(C.CanonError):
            C.dumps({"outer": {chr(0xD800): 1}})

    def test_non_object_top_level_is_refused(self):
        for bad in ("[1, 2]", '"text"', "42", "null"):
            with self.assertRaises(C.CanonError, msg=f"accepted {bad}"):
                C.loads(bad)

    # ---- deep nesting is refused as CanonError, not an uncaught RecursionError ------------
    def test_deeply_nested_loads_raises_canonerror(self):
        # F2: past the interpreter recursion limit json.loads raises RecursionError; loads()
        # must convert it to CanonError so callers catching CanonError get a refusal, not a crash.
        deep = '{"a":' * 1200 + "0" + "}" * 1200
        with self.assertRaises(C.CanonError):
            C.loads(deep)

    def test_deeply_nested_dumps_raises_canonerror(self):
        obj = 0
        for _ in range(1200):
            obj = {"a": obj}
        with self.assertRaises(C.CanonError):
            C.dumps(obj)

    def test_deeply_nested_roundtrips_returns_false(self):
        deep = '{"a":' * 1200 + "0" + "}" * 1200
        self.assertFalse(C.roundtrips(deep), "deep nesting must round-trip False, not raise")

    def test_surrounding_whitespace_is_not_canonical(self):
        self.assertFalse(C.roundtrips(' {"a": 1}'))
        self.assertFalse(C.roundtrips('{"a": 1}\n'))
        self.assertTrue(C.roundtrips('{"a": 1}'))

    # ---- property over generated data ---------------------------------------------------
    def test_roundtrip_property(self):
        import random
        rng = random.Random(11)
        for _ in range(1000):
            obj = {"v": self._gen(rng, 0)}
            text = C.dumps(obj)
            self.assertEqual(C.dumps(C.loads(text)), text)
            self.assertTrue(C.roundtrips(text), f"own output not canonical: {text[:70]}")

    def test_layout_variants_of_one_value_are_not_all_canonical(self):
        canonical = '{"a": 1, "b": 2}'
        variants = ['{"b": 2, "a": 1}', '{"a":1,"b":2}', '{"a": 1,"b": 2}', '{"a": 1, "b": 2 }']
        self.assertTrue(C.roundtrips(canonical))
        for v in variants:
            self.assertFalse(C.roundtrips(v), f"variant accepted: {v}")

    def _gen(self, rng, depth):
        kinds = ["int", "float", "str", "bool", "null", "list", "dict"] if depth < 3 else ["int", "str", "bool"]
        kind = rng.choice(kinds)
        if kind == "int":
            return rng.randint(-10**6, 10**6)
        if kind == "float":
            return round(rng.uniform(-1000, 1000), rng.choice([1, 2, 3]))
        if kind == "str":
            return rng.choice(["café", "plain", "with space", "χψω", "", "a" * 40, 'quote"inside'])
        if kind == "bool":
            return rng.choice([True, False])
        if kind == "null":
            return None
        if kind == "list":
            return [self._gen(rng, depth + 1) for _ in range(rng.randint(0, 4))]
        return {rng.choice(["a", "b", "z", "stage", "host"]): self._gen(rng, depth + 1)
                for _ in range(rng.randint(0, 4))}

    # ---- compatibility with what already exists -----------------------------------------
    def test_default_dumps_output_is_accepted_as_canonical(self):
        """Anything the current writer produces must already be canonical under this module —
        otherwise the change rewrites the archive and invalidates every block hash."""
        obj = {"stage": "plan", "gate_rc": 0, "residual_risk": 0.01, "nest": {"b": 1, "a": [2]}}
        legacy = json.dumps(obj, sort_keys=True)
        self.assertEqual(C.dumps(obj), legacy)
        self.assertTrue(C.roundtrips(legacy))


if __name__ == "__main__":
    unittest.main()
