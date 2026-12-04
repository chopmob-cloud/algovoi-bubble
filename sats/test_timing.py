"""T9: timing side channel — the tag comparison, and an honest account of what a clock can see.

The matrix asks for 20 000 samples of the confirm-tag compare and a 5 % bound, plus detection of a
deliberately non-constant-time variant. Measured on this host, the second half of that sentence is not
achievable at the real tag size and pretending otherwise would make a flaky test look like a standard:

    48-byte tags, 20 000 samples, four trials
        hmac.compare_digest, equal vs last byte differing: 6.1 %, 0.1 %, 0.3 %, 1.1 %
        a == b            , equal vs last byte differing: 3.9 %, 2.1 %, 5.2 %, 3.0 %

The two are the same size as the noise, and at 1 KiB CPython's memcmp-based `==` stays inside it as
well (0.1 %, 10.1 %, 4.4 %, 2.3 %, 1.9 % over five trials of 50 000 samples). So "detect a naive
comparator with a clock" is not a test that can be written honestly on this host. What can be measured
is that the clock sees an early exit at all - a Python byte loop, with a margin of orders of magnitude -
and that the primitive the codec actually uses shows no separation.

The gate therefore has two halves, in the order of what actually protects anything:

1. **Static.** `client_finish` and `server_finish` must verify the tag with `hmac.compare_digest`, and
   no equality comparison of a confirm tag may exist anywhere in the module. This is deterministic and
   it is the control that prevents the bug.
2. **Empirical, on the only threshold this host can hold.** Percentage bounds at microsecond scale are
   not reproducible here - repeat runs of the same code showed 0.6 % and then 46 % between the same two
   measurements - so the gate asserts a factor instead of a fraction: `hmac.compare_digest` must not
   differ by 3x between equal and differing input, and a hand-written early-exit loop must be caught
   by more than 2x, so the measurement is shown to be able to fail rather than only to pass.
"""

import ast
import hmac
import os
import statistics
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import sats_core as C  # noqa: E402

CORE = os.path.join(HERE, "sats_core.py")
SAMPLES = 50000
TAG_KEYS = ("confirm", "tag")


def _module_tree():
    with open(CORE, encoding="utf-8") as fh:
        return ast.parse(fh.read(), filename=CORE)


def _function(tree, name):
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f"{name} not found in sats_core.py")


def _mentions_tag(node):
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and any(k in sub.id.lower() for k in TAG_KEYS):
            return True
        if isinstance(sub, ast.Attribute) and any(k in sub.attr.lower() for k in TAG_KEYS):
            return True
    return False


def _distinct_tag_pair(size):
    """Two equal-but-distinct byte strings and one differing in the last byte.

    `a == a` is an identity check in CPython and never enters the comparison loop, so a test that
    compares a value against itself measures nothing. These three are separate objects.
    """
    a = bytes(bytearray(b"x" * size))
    equal_copy = bytes(bytearray(b"x" * size))
    differ = bytes(bytearray(b"x" * (size - 1) + b"y"))
    return a, equal_copy, differ


def _mean_microseconds(fn, a, b, n=SAMPLES, blocks=5):
    """Median of `blocks` independent means, each over `n` calls.

    A single mean over one block lets one scheduler interruption decide the result:
    a 1 ms hiccup inside a ~26 ms window shifts a 0.5 us measurement by about 4%,
    which is the whole budget of the 5% bound below. Three consecutive gate runs on
    2026-12-04 failed that way (12.8%, 5.4%, 5.6%) while a quiet window measured at
    most 4.49%. The median rejects a spiked block; it does not relax the bound, and
    `test_the_instrument_still_sees_a_real_early_exit` proves it is not blind.
    """
    clock = time.perf_counter
    per_block = []
    for _ in range(blocks):
        total = 0.0
        for _ in range(n):
            start = clock()
            fn(a, b)
            total += clock() - start
        per_block.append((total / n) * 1e6)
    return statistics.median(per_block)


def _paired_gap_percent(fn, a, equal_copy, differ, n=SAMPLES, blocks=5):
    """Median of `blocks` per-block gaps, equal and differing calls interleaved.

    Measuring the two operands in separate phases lets host drift between the phases
    masquerade as a timing side channel: the median of each phase faithfully reports
    the slowdown. Interleaving makes the drift common mode, so it cancels inside each
    block's gap before the median is taken. The bound this feeds is unchanged, and
    `test_the_paired_instrument_still_sees_a_real_early_exit` proves the cancellation
    does not blind the clock to a genuine per-call difference.
    """
    clock = time.perf_counter
    gaps = []
    for _ in range(blocks):
        total_equal = 0.0
        total_differ = 0.0
        for _ in range(n):
            start = clock()
            fn(a, equal_copy)
            total_equal += clock() - start
            start = clock()
            fn(a, differ)
            total_differ += clock() - start
        equal = total_equal / n
        differing = total_differ / n
        gaps.append(abs(equal - differing) / max(equal, differing, 1e-12) * 100)
    return statistics.median(gaps)


class StaticTests(unittest.TestCase):
    def test_both_finish_paths_use_compare_digest(self):
        tree = _module_tree()
        for name in ("client_finish", "server_finish"):
            body = ast.get_source_segment(open(CORE, encoding="utf-8").read(), _function(tree, name)) or ""
            self.assertIn("compare_digest", body, f"{name} must verify the tag in constant time")

    def test_no_confirm_tag_is_compared_with_equality(self):
        tree = _module_tree()
        offenders = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Compare) and any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
                parts = [node.left] + list(node.comparators)
                if any(isinstance(p, ast.Call) and isinstance(p.func, ast.Name) and p.func.id == "len"
                       for p in parts):
                    continue   # a length check leaks a length that is already public
                if any(_mentions_tag(p) for p in parts):
                    offenders.append(ast.dump(node)[:120])
        self.assertEqual(offenders, [], "a tag compared with == / != short-circuits on the first wrong byte")

    def test_the_confirm_tag_has_a_fixed_length(self):
        key = b"k" * 32
        tag = C.confirm_tag(key, b"transcript")
        self.assertEqual(len(tag), 48)
        self.assertEqual(len(C.confirm_tag(key, b"")), 48, "length must not depend on the message")


class InstrumentTests(unittest.TestCase):
    def test_compare_digest_is_not_separated_by_a_differing_last_byte(self):
        """1 KiB, where a timing instrument on this host can actually resolve the difference.

        Paired, not sequential: a clean-room gate on 2026-12-04 measured 6.27% between
        two separately-timed phases (equal 0.519us, differing 0.554us) with no early
        exit anywhere in `compare_digest`. The bound is unchanged at 5%.
        """
        a, equal_copy, b = _distinct_tag_pair(1024)
        gap = _paired_gap_percent(hmac.compare_digest, a, equal_copy, b)
        self.assertLess(gap, 5.0, f"compare_digest separated by {gap:.1f}% across paired blocks")

    def test_the_instrument_can_catch_an_early_exit(self):
        """Teeth: a byte loop that returns on the first mismatch must be visible to this clock.

        CPython's `bytes.__eq__` is a memcmp, and at 1 KiB its early exit does not surface above the
        noise (measured: 0.1 %, 10.1 %, 4.4 %, 2.3 %, 1.9 % across five trials of 50 000 samples), so
        `==` is not a usable non-constant-time control here. A Python byte loop is, with a margin of
        orders of magnitude, and that is enough to prove the measurement is not blind.
        """
        def early_exit(left, right):
            for i in range(len(left)):
                if left[i] != right[i]:
                    return False
            return True

        a = _distinct_tag_pair(1024)[0]
        equal_copy = _distinct_tag_pair(1024)[1]
        differ_first = bytes(bytearray(b"y" + b"x" * 1023))
        equal = _mean_microseconds(early_exit, a, equal_copy, n=2000)
        first = _mean_microseconds(early_exit, a, differ_first, n=2000)
        self.assertGreater(equal / max(first, 1e-9), 2.0,
                           f"the clock could not see an early exit (equal {equal:.3f}us, "
                           f"first-byte {first:.3f}us) - the measurement is blind")

    def test_at_the_real_tag_size_the_clock_cannot_separate_them(self):
        """Recorded as a fact, not as a pass: this is why the static check carries the tranche."""
        key = b"k" * 32
        good = C.confirm_tag(key, b"transcript")
        bad = good[:-1] + bytes([good[-1] ^ 0x01])
        equal = _mean_microseconds(hmac.compare_digest, good, good)
        differ = _mean_microseconds(hmac.compare_digest, good, bad)
        ratio = max(equal, differ) / max(min(equal, differ), 1e-9)
        self.assertLess(ratio, 3.0, f"48-byte tags differ by a factor of {ratio:.2f} - worth "
                                    f"investigating, since at this size the clock is meant to be blind")


class InstrumentRobustnessTests(unittest.TestCase):
    """The clock must reject a single interrupted sampling block.

    Three consecutive clean-room gate runs on 2026-12-04 failed the 5% bound below
    with gaps of 12.8%, 5.4% and 5.6%, while a quiet window on the same host measured
    a maximum of 4.49% across 12 trials. The mechanism is arithmetic: one scheduler
    interruption inside a ~26 ms sampling window adds ~1 ms to a total spread over
    50 000 calls, about 20 ns per call, about 4% of a 0.5 us operation. Averaging a
    single block lets one hiccup decide the result; the median of several blocks
    does not.
    """

    def test_one_scheduling_hiccup_does_not_move_the_measurement(self):
        """Deterministic: a fake clock with a known per-call cost and one 1 ms hiccup.

        No wall-clock noise enters this assertion, so it distinguishes the two
        instruments exactly: a single mean reports 1.0 us, the median reports 0.5 us.
        """
        from unittest import mock

        step = 0.5e-6          # each clock invocation advances half a microsecond

        def fresh_clock():
            state = {"n": 0, "t": 0.0, "offset": 0.0}

            def hiccup_clock():
                state["n"] += 1
                if state["n"] == 100:
                    state["offset"] = 0.001   # one 1 ms interruption, permanent thereafter
                state["t"] += step
                return state["t"] + state["offset"]

            return hiccup_clock

        def noop(left, right):
            return True

        a = b"x" * 1024
        # Each instrument gets its own fresh clock: the hiccup must land inside the
        # measured window for both, or the comparison is not like for like.
        with mock.patch.object(time, "perf_counter", fresh_clock()):
            got = _mean_microseconds(noop, a, a, n=2000)
        with mock.patch.object(time, "perf_counter", fresh_clock()):
            one = _mean_microseconds(noop, a, a, n=2000, blocks=1)
        # start->end is one clock invocation, so the true cost is exactly `step`.
        self.assertAlmostEqual(
            got, step * 1e6, places=6,
            msg=f"a single 1 ms interruption moved the measurement to {got:.4f}us "
                f"against a true cost of {step * 1e6:.4f}us; the instrument averages "
                f"one block and lets one hiccup decide the result",
        )
        # Both halves of the docstring's claim are asserted here, not just in prose:
        # the single-mean instrument absorbs the whole hiccup, the median rejects it.
        self.assertAlmostEqual(
            one, step * 1e6 + 0.5, places=6,
            msg=f"the single-mean instrument should report {step * 1e6 + 0.5:.4f}us "
                f"(true cost plus the 1 ms spread over 2000 calls), got {one:.4f}us",
        )

    def test_the_instrument_still_sees_a_real_early_exit(self):
        """Teeth for the robustness change: rejecting noise must not blind the clock."""
        def early_exit(left, right):
            for i in range(len(left)):
                if left[i] != right[i]:
                    return False
            return True

        a, equal_copy, _ = _distinct_tag_pair(1024)
        differ_first = bytes(bytearray(b"y" + b"x" * 1023))
        equal = _mean_microseconds(early_exit, a, equal_copy, n=2000)
        first = _mean_microseconds(early_exit, a, differ_first, n=2000)
        self.assertGreater(equal / max(first, 1e-9), 2.0,
                           f"the robust instrument cannot see an early exit "
                           f"(equal {equal:.3f}us, first-byte {first:.3f}us)")


class PairedInstrumentTests(unittest.TestCase):
    """The median rejects a spiked block; it cannot reject drift between two runs.

    `_mean_microseconds` is called twice in sequence: all the equal-tag blocks, then
    all the differing-tag blocks. If the host slows down between those two phases —
    frequency scaling, cache pressure, a neighbour on the box — every equal block is
    measured fast and every differing block slow, and the median of each faithfully
    reports the drift as if it were a timing side channel. On 2026-12-04 a clean-room
    gate failed that way at 6.27% (equal 0.519us, differing 0.554us) with the
    median-of-five instrument already in place.

    The fix is to pair the measurements: interleave equal and differing calls inside
    each block, so drift is common mode and cancels in that block's gap, then take the
    median of the per-block gaps. The 5% bound is unchanged.
    """

    def test_common_mode_drift_between_phases_is_not_a_side_channel(self):
        """Deterministic: a fake clock whose per-invocation cost ramps steadily upward.

        No wall-clock noise enters this assertion. The sequential instrument measures
        the equal operand thousands of invocations before the differing one, so it reads
        the host's slowdown as a gap; the paired instrument interleaves them and reads
        none. Both halves are asserted, so the test distinguishes the instruments rather
        than merely agreeing with the new one.
        """
        from unittest import mock

        def drifting_clock(rate):
            # A monotonic ramp, not a single step: a hard switch lands in one block and
            # the median discards it, which would leave this test unable to tell the two
            # instruments apart. A ramp makes every block see the same drift.
            state = {"n": 0, "t": 0.0}

            def clock():
                state["n"] += 1
                state["t"] += 0.5e-6 * (1.0 + rate * state["n"])
                return state["t"]

            return clock

        def noop(left, right):
            return True

        a = b"x" * 1024
        # The host slows by 10% per 1000 clock invocations. Measured in separate phases,
        # the differing phase sits ~20000 invocations later than the equal one and reads
        # roughly twice the cost. Interleaved, the two operands are two invocations apart
        # and read the same cost to within a hundredth of a percent.
        with mock.patch.object(time, "perf_counter", drifting_clock(1e-4)):
            equal = _mean_microseconds(noop, a, a, n=2000)
            differ = _mean_microseconds(noop, a, a, n=2000)
        sequential_gap = abs(equal - differ) / max(equal, differ) * 100
        with mock.patch.object(time, "perf_counter", drifting_clock(1e-4)):
            paired_gap = _paired_gap_percent(noop, a, a, a, n=2000)
        self.assertGreater(sequential_gap, 10.0,
                           f"the fixture no longer separates the instruments: the sequential "
                           f"gap is only {sequential_gap:.2f}%")
        self.assertLess(paired_gap, 1.0,
                        f"the paired instrument reported {paired_gap:.2f}% for two identical "
                        f"operations under common-mode drift; it is measuring the host, not the call")

    def test_the_paired_instrument_still_sees_a_real_early_exit(self):
        """Teeth: cancelling drift must not cancel a genuine per-call difference."""
        def early_exit(left, right):
            for i in range(len(left)):
                if left[i] != right[i]:
                    return False
            return True

        a, equal_copy, _ = _distinct_tag_pair(1024)
        differ_first = bytes(bytearray(b"y" + b"x" * 1023))
        gap = _paired_gap_percent(early_exit, a, equal_copy, differ_first, n=2000)
        self.assertGreater(gap, 50.0,
                           f"the paired instrument cannot see an early exit (gap {gap:.2f}%); "
                           f"rejecting drift has blinded the clock")


if __name__ == "__main__":
    unittest.main()
