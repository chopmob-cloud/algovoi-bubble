# SPDX-License-Identifier: Apache-2.0
"""Gate for E6: resource limits and hostile paths.

A verifier that reads whatever it is handed is a denial-of-service target: a bubble with a million
blocks, a 4 GB artefact, or a stored path of `../../../../etc/passwd` turned into a file read. The
seal stores paths as strings and resolves them later, so the validation has to be a rule about the
*string*, enforced before anything touches the filesystem.

Contract (`sats_limits.py`):

    MAX_PATH_LEN = 260          characters in the whole stored path
    MAX_DEPTH = 32              path segments
    MAX_SEGMENT_BYTES = 255     UTF-8 bytes in one segment
    MAX_ARTEFACT_BYTES = 67108864
    MAX_BLOCKS = 10000
    MAX_LEDGER_BYTES = 268435456

    class LimitError(ValueError)
    def is_device_name(segment: str) -> bool
    def check_path(p: str) -> str              # returns p unchanged, or raises LimitError
    def check_artefact_size(n: int) -> None    # raises above the cap
    def check_block_count(n: int) -> None
    def check_ledger_size(n: int) -> None

`check_path` accepts exactly these shapes: relative, `/`-separated, no empty/`.`/`..` segment, no
control character, no backslash, no leading `/` or `~`, no `:`, at most 32 segments, each segment
1..255 UTF-8 bytes with no trailing space or dot and not a reserved device name (CON PRN AUX NUL
COM1-9 LPT1-9, case-insensitive, extension ignored). A non-`str` input raises `LimitError`, not
`TypeError` — the caller must not have to catch two exception types.

This gate proves the rules **discriminate**: 10 000 generated hostile names must all be refused,
and 500 generated legitimate names must all be accepted. Without the positive control, a function
that raises on everything would pass.
"""

from __future__ import annotations

import random
import unittest

import sats_limits as L


class PathRuleTests(unittest.TestCase):
    def test_accepts_ordinary_stored_paths(self):
        for p in ("artifacts/plan.txt", "logs/gate-plan.log", "transcripts/plan.json",
                  "a/b/c/d.json", "artifacts/secure-transaction-plan.md"):
            self.assertEqual(L.check_path(p), p, p)

    def test_accepts_dotfiles_and_dot_prefixes(self):
        for p in ("a/.hidden", "a/..y/z.txt", "config/.keep", "a/v1.2/b"):
            self.assertEqual(L.check_path(p), p, p)

    def test_accepts_unicode_and_spaces_inside_segments(self):
        for p in ("unicode/χψω.json", "a b/c d.txt", "café/naïve.md"):
            self.assertEqual(L.check_path(p), p, p)

    def test_returns_the_input_unchanged(self):
        p = "artifacts/plan.txt"
        self.assertIs(L.check_path(p), p)

    # ---- the rules, one at a time -------------------------------------------------------
    def test_traversal_is_refused(self):
        for p in ("../x", "a/../../x", "a/../b", "..", "./x", "a/./b", "a/b/.."):
            with self.assertRaises(L.LimitError, msg=p):
                L.check_path(p)

    def test_absolute_forms_are_refused(self):
        for p in ("/etc/passwd", "~/x", "C:/x", "c:\\x", "\\\\srv\\share\\x", "//srv/share"):
            with self.assertRaises(L.LimitError, msg=p):
                L.check_path(p)

    def test_empty_and_broken_segments_are_refused(self):
        for p in ("", "a//b", "a/", "/a", "a\\b"):
            with self.assertRaises(L.LimitError, msg=repr(p)):
                L.check_path(p)

    def test_control_characters_are_refused(self):
        for p in ("a/\x00b", "a/\nb", "a/\x1fb", "a/\x7fb", "a/\tb"):
            with self.assertRaises(L.LimitError, msg=repr(p)):
                L.check_path(p)

    def test_device_names_are_refused(self):
        for p in ("CON", "con", "a/NUL", "a/com1.txt", "a/LPT9.log", "aux/x", "prn",
                  # Windows strips trailing spaces and dots before resolving, so these are devices too
                  "CON .txt", "con .log", "NUL .", "COM1 .txt", "a/aux ."):
            with self.assertRaises(L.LimitError, msg=p):
                L.check_path(p)

    def test_device_names_are_recognised_by_stem(self):
        self.assertTrue(L.is_device_name("COM1.txt"))
        self.assertTrue(L.is_device_name("nul "))
        self.assertTrue(L.is_device_name("CON .txt"))
        self.assertTrue(L.is_device_name("CON."))
        self.assertTrue(L.is_device_name("nul .log"))
        self.assertFalse(L.is_device_name("console"))
        self.assertFalse(L.is_device_name("com10"))
        self.assertFalse(L.is_device_name("b.CON"))
        self.assertFalse(L.is_device_name("CON X"))

    def test_trailing_space_or_dot_is_refused(self):
        for p in ("a /b", "a./b", "a/b.", "a/b "):
            with self.assertRaises(L.LimitError, msg=repr(p)):
                L.check_path(p)

    def test_alternate_data_stream_colon_is_refused(self):
        for p in ("a/b:c", "a/b::$DATA", "a/file.txt:stream"):
            with self.assertRaises(L.LimitError, msg=p):
                L.check_path(p)

    def test_limits(self):
        with self.assertRaises(L.LimitError):
            L.check_path("a" * (L.MAX_PATH_LEN + 1))
        with self.assertRaises(L.LimitError):
            L.check_path("/".join(["d"] * (L.MAX_DEPTH + 1)))
        with self.assertRaises(L.LimitError):
            L.check_path("a/" + "é" * (L.MAX_SEGMENT_BYTES // 2 + 1))
        # a single 255-byte segment is the boundary; 256 bytes is refused (rule above), and a
        # multi-segment path may use the full character budget only if every segment stays under it
        self.assertEqual(L.check_path("a" * L.MAX_SEGMENT_BYTES), "a" * L.MAX_SEGMENT_BYTES)
        self.assertEqual(L.check_path("/".join(["d"] * L.MAX_DEPTH)), "/".join(["d"] * L.MAX_DEPTH))

    def test_non_string_input_raises_limiterror(self):
        for bad in (None, 42, b"a/b", ["a"], {"a": 1}):
            with self.assertRaises(L.LimitError, msg=repr(bad)):
                L.check_path(bad)

    # ---- size caps ----------------------------------------------------------------------
    def test_size_caps(self):
        L.check_artefact_size(0)
        L.check_artefact_size(L.MAX_ARTEFACT_BYTES)
        with self.assertRaises(L.LimitError):
            L.check_artefact_size(L.MAX_ARTEFACT_BYTES + 1)
        with self.assertRaises(L.LimitError):
            L.check_artefact_size(-1)
        L.check_block_count(L.MAX_BLOCKS)
        with self.assertRaises(L.LimitError):
            L.check_block_count(L.MAX_BLOCKS + 1)
        L.check_ledger_size(L.MAX_LEDGER_BYTES)
        with self.assertRaises(L.LimitError):
            L.check_ledger_size(L.MAX_LEDGER_BYTES + 1)

    def test_caps_reject_non_integers(self):
        for fn in (L.check_artefact_size, L.check_block_count, L.check_ledger_size):
            for bad in (None, "12", 1.5, True):
                with self.assertRaises(L.LimitError, msg=f"{fn.__name__}({bad!r})"):
                    fn(bad)


    def test_lone_surrogate_segment_is_a_limit_error(self):
        with self.assertRaises(L.LimitError):
            L.check_path("a/" + chr(0xD800))


class GeneratedNameTests(unittest.TestCase):
    """10 000 hostile names refused, 500 legitimate names accepted."""

    HOSTILE_TARGET = 10_000
    LEGIT_TARGET = 500

    def hostile(self):
        rng = random.Random(20261201)
        prefixes = ["../", "..\\", "/", "\\", "C:\\", "c:/", "\\\\srv\\share\\", "~/", "./",
                    "a/../", "a/..\\", ".//", "//", "a//", "~/../", "../a/"]
        devices = ["CON", "con", "NUL", "nul", "AUX", "PRN", "COM1", "com9", "LPT1", "lpt9",
                   "CON.txt", "nul.log", "Com3.json", "PRN ", "aux."]
        chars = [chr(i) for i in range(0x20)] + [chr(0x7F)]
        made = 0

        def emit(p):
            nonlocal made
            made += 1
            yield p

        # 1. traversal / absolute / drive / UNC prefixes
        for i in range(2500):
            yield rng.choice(prefixes) + rng.choice(["x", "a/b", "etc/passwd", "keys/key.priv.pem",
                                                     "artifacts/plan.txt", "x.json"])
        # 2. control characters injected into an otherwise valid path
        for i in range(1500):
            base = rng.choice(["a/b", "artifacts/plan.txt", "logs/x.log"])
            pos = rng.randrange(len(base) + 1)
            yield base[:pos] + rng.choice(chars) + base[pos:]
        # 3. over-long segments and over-long totals
        for i in range(1200):
            n = rng.randrange(L.MAX_SEGMENT_BYTES + 1, L.MAX_SEGMENT_BYTES * 4)
            yield rng.choice(["a/", "", "artifacts/"]) + "x" * n
        for i in range(600):
            n = rng.randrange(L.MAX_PATH_LEN + 1, L.MAX_PATH_LEN * 6)
            yield ("a" * (n // 2)) + "/" + ("b" * (n - n // 2 - 1))
        # 4. too many segments
        for i in range(800):
            depth = rng.randrange(L.MAX_DEPTH + 1, L.MAX_DEPTH * 3)
            yield "/".join("d" for _ in range(depth))
        # 5. reserved device names, at any position
        for i in range(1200):
            dev = rng.choice(devices)
            where = rng.choice([dev, "a/" + dev, dev + "/b", "a/b/" + dev,
                                dev + " .txt", dev + ".", dev + " .log"])
            yield where
        # 6. trailing space or dot
        for i in range(700):
            yield rng.choice(["a ", "a.", "ab ", "ab."]) + rng.choice(["/b", "/b.", "/b ", "/b/c", ""])
        # 7. empty segments / broken separators
        for i in range(600):
            yield rng.choice(["a//b", "a/", "/a", "//", "a///b", "a\\b", "a\\\\b", ""])
        # 8. alternate data stream / colon
        for i in range(500):
            yield rng.choice(["a/b:c", "a/b::$DATA", "a/file.txt:stream", "C:file", "a:/b"])
        # 9. non-string values (the function must still raise LimitError)
        for i in range(400):
            yield rng.choice([None, 42, 3.5, b"a/b", ["a"], {"a": 1}, True])

    def legitimate(self):
        rng = random.Random(777)
        words = ["artifacts", "logs", "transcripts", "a", "b", "deep", "dir", "χψω", "café",
                 "with space", ".hidden", "v1.2", "..y"]
        for i in range(self.LEGIT_TARGET):
            depth = rng.randrange(1, 5)
            segs = [rng.choice(words) for _ in range(depth - 1)]
            stem = rng.choice(["plan", "gate", "note", "x", "data"]) + str(i)
            segs.append(stem + rng.choice([".json", ".txt", ".log", ".md"]))
            p = "/".join(segs)
            if len(p) <= L.MAX_PATH_LEN:
                yield p

    def test_ten_thousand_hostile_names_are_refused(self):
        refused = 0
        accepted = []
        for p in self.hostile():
            refused += 1
            try:
                L.check_path(p)
            except L.LimitError:
                continue
            except Exception as exc:  # a TypeError is a contract violation, not a pass
                accepted.append((p, f"wrong exception {type(exc).__name__}"))
                continue
            accepted.append((p, "accepted"))
        self.assertEqual(refused, self.HOSTILE_TARGET,
                         f"generator produced {refused} names, expected {self.HOSTILE_TARGET}")
        self.assertEqual(accepted, [],
                         f"{len(accepted)} of {refused} hostile names accepted: {accepted[:5]}")

    def test_five_hundred_legitimate_names_are_accepted(self):
        checked = 0
        for p in self.legitimate():
            checked += 1
            self.assertEqual(L.check_path(p), p, p)
        self.assertGreaterEqual(checked, self.LEGIT_TARGET, f"only {checked} legitimate names generated")

    def test_generation_is_bounded(self):
        import time
        start = time.monotonic()
        for _ in self.hostile():
            pass
        for _ in self.legitimate():
            pass
        self.assertLess(time.monotonic() - start, 10.0, "name generation is too slow for a 60 s suite")


if __name__ == "__main__":
    unittest.main()
