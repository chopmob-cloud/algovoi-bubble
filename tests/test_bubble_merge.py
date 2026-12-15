# SPDX-License-Identifier: Apache-2.0
"""Gate for bubble_merge: related bubbles get stronger when they fuse; unrelated ones are refused.

    clash(a_dir, b_dir) -> {"related", "kind", "common_prefix", "reason"}
    merge(a_dir, b_dir, out_dir) -> {"out_dir", "relationship", "window", "shared",
                                     "single_parent", "tombstoned", "alive", "stronger_by"}
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import tempfile
import unittest

import bubble_merge as M
from bubble_pki import HYBRID_PQC_AVAILABLE


def _symlinks_supported() -> bool:
    """Capability probe: can this host create symlinks without special privilege?

    Windows gates symlink creation behind SeCreateSymbolicLinkPrivilege, so the
    symlink-planting tests skip there rather than fail on a missing privilege.
    """
    with tempfile.TemporaryDirectory() as probe:
        target = os.path.join(probe, "target")
        os.makedirs(target)
        link = os.path.join(probe, "link")
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError, AttributeError):
            return False
        return True


SYMLINKS_SUPPORTED = _symlinks_supported()


def _publish_renames(side_effect):
    """Patch the publish rename wherever the code routes it.

    The real publish calls bubble_merge._rename_noreplace (renameat2 with
    RENAME_NOREPLACE on Linux; os.rename elsewhere).  The MG24 mutant reverts
    the publish to a plain os.rename path call.  Patching both makes an
    injected failure (EXDEV, KeyboardInterrupt, a racing swap) fire on either
    route, so the test pins behaviour and still kills the mutant.
    """
    import contextlib
    import unittest.mock as _mock

    stack = contextlib.ExitStack()
    stack.enter_context(_mock.patch.object(M, "_rename_noreplace", side_effect=side_effect))
    stack.enter_context(_mock.patch.object(M.os, "rename", side_effect=side_effect))
    return stack


def make_bubble(path, *, root="root-a", lineage=("k1",), window=30, eras=(), destroyed=()):
    os.makedirs(path, exist_ok=True)
    with open(os.path.join(path, "lineage.json"), "w", encoding="utf-8") as fh:
        json.dump({"root": root, "path": list(lineage), "window": window}, fh)
    with open(os.path.join(path, "index.json"), "w", encoding="utf-8") as fh:
        json.dump({"destroyed": list(destroyed)}, fh)
    for era in eras:
        with open(os.path.join(path, f"{era:012d}"), "w", encoding="utf-8") as fh:
            fh.write(f"key-for-era-{era}")
    return path


def tree_hash(path):
    h = hashlib.sha256()
    for name in sorted(os.listdir(path)):
        full = os.path.join(path, name)
        h.update(name.encode())
        h.update(open(full, "rb").read())
    return h.hexdigest()


# --- authority fixtures (same key material pattern as test_composite_authority) ---

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # hosts without ML-DSA support: key-dependent tests skip
    mldsa = None

import sign_binding
from bubble_pki import FixedEpochSource
from composite_authority import (
    AUTHORITY_SUITE, AuthorityProof, CompositeAuthority, Lineage,
)


def _keypair():
    """A distinct (classical, pqc) key pair for one lineage."""
    if mldsa is None:
        raise unittest.SkipTest("ML-DSA-65 unavailable on this cryptography build")
    return Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()


def _lineage(lineage_id, ed, ml):
    return Lineage(lineage_id=lineage_id,
                   classical_pk=ed.public_key().public_bytes_raw(),
                   pqc_pk=ml.public_key().public_bytes_raw())


def _proof(lineage_id, ed, ml, challenge, *, era):
    """A legitimate era-bound proof: a hybrid signature over the challenge."""
    bundle = sign_binding.bundle_for(classical_key=ed, pqc_key=ml,
                                     suite_id=AUTHORITY_SUITE, era=era,
                                     payload=challenge)
    assert bundle.classical_sig is not None and bundle.pqc_sig is not None, \
        "bundle_for always produces both halves of the hybrid signature"
    return AuthorityProof(lineage_id=lineage_id,
                          classical_sig=bundle.classical_sig,
                          pqc_sig=bundle.pqc_sig)


def make_authority(names=("a", "b"), threshold=2, epoch=7):
    """A threshold authority over `names` lineages plus the keys they hold."""
    keys = {n: _keypair() for n in names}
    lin = {n: _lineage(n, *keys[n]) for n in names}
    auth = CompositeAuthority(lineages=list(lin.values()), threshold=threshold,
                              epoch_source=FixedEpochSource(epoch))
    return auth, keys


def gated_merge(a, b, out, *, names=("a", "b"), threshold=2, epoch=7,
                nonce=b"merge-nonce", staging_root=None):
    """merge() under a valid k-of-n authorisation over the canonical challenge."""
    auth, keys = make_authority(names=names, threshold=threshold, epoch=epoch)
    challenge = M.merge_challenge(a, b, nonce, out_dir=out)
    proofs = [_proof(n, *keys[n], challenge, era=epoch)
              for n in sorted(keys)[:threshold]]
    return M.merge(a, b, out, authority=auth, proofs=proofs, nonce=nonce,
                   staging_root=staging_root)


class RelationshipTests(unittest.TestCase):
    def test_different_roots_are_unrelated(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), root="root-a")
        b = make_bubble(tempfile.mkdtemp(), root="root-b")
        self.assertFalse(M.clash(a, b)["related"])

    def test_the_refusal_names_both_roots(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), root="root-a")
        b = make_bubble(tempfile.mkdtemp(), root="root-b")
        with self.assertRaises(M.MergeError) as ctx:
            M.merge(a, b, os.path.join(tempfile.mkdtemp(), "out"))
        self.assertIn("different roots", str(ctx.exception))
        self.assertIn("root-a", str(ctx.exception))

    def test_the_two_kinds_of_no_read_differently(self) -> None:
        """Different roots and divergent paths are different facts; one sentence for both is a false report."""
        a = make_bubble(tempfile.mkdtemp(), root="root-a", lineage=("k1",))
        b = make_bubble(tempfile.mkdtemp(), root="root-b", lineage=("k1",))
        c = make_bubble(tempfile.mkdtemp(), root="root-a", lineage=("kZ",))
        told_different_root = M.clash(a, b)["reason"]
        told_divergent_path = M.clash(a, c)["reason"]
        self.assertIn("different roots", told_different_root)
        self.assertIn("no shared key on the path", told_divergent_path)
        self.assertNotEqual(told_different_root, told_divergent_path)

    def test_a_shared_root_with_diverging_paths_is_a_sibling(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        r = M.clash(a, b)
        self.assertTrue(r["related"])
        self.assertEqual(r["kind"], "sibling")

    def test_a_prefix_path_is_an_ancestor(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1",))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "child"))
        self.assertEqual(M.clash(a, b)["kind"], "ancestor")

    def test_an_identical_path_is_the_same_bubble(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "k2"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "k2"))
        self.assertEqual(M.clash(a, b)["kind"], "same")

    def test_a_bubble_without_a_lineage_cannot_merge(self) -> None:
        a = make_bubble(tempfile.mkdtemp())
        b = tempfile.mkdtemp()
        with self.assertRaises(M.MergeError) as ctx:
            M.clash(a, b)
        self.assertIn("no lineage record", str(ctx.exception))


class StrengthTests(unittest.TestCase):
    def test_a_shared_era_needs_both_parents(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[4])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[4])
        out = os.path.join(tempfile.mkdtemp(), "out")
        gated_merge(a, b, out)
        index = json.load(open(os.path.join(out, "index.json"), encoding="utf-8"))
        self.assertEqual(len(index["requires"]["4"]), 2,
                         "a shared era that needs one key is not stronger — it needs both")

    def test_an_era_destroyed_on_either_side_stays_destroyed(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[4], destroyed=[4])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[4])
        out = os.path.join(tempfile.mkdtemp(), "out")
        gated_merge(a, b, out)
        self.assertFalse(os.path.exists(os.path.join(out, "000000000004")), "destruction must win")
        self.assertIn(4, json.load(open(os.path.join(out, "index.json"), encoding="utf-8"))["destroyed"])

    def test_destruction_wins_in_either_order(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[4])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[4], destroyed=[4])
        out = os.path.join(tempfile.mkdtemp(), "out")
        gated_merge(a, b, out)
        self.assertNotIn(4, M._era_files(out))

    def test_retention_takes_the_shorter_window(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), window=30)
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), window=7)
        out = os.path.join(tempfile.mkdtemp(), "out")
        r = gated_merge(a, b, out)
        self.assertEqual(r["window"], 7, "fusion must not extend how long a replica stays readable")

    def test_a_merge_cannot_resurrect_an_era(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1], destroyed=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        gated_merge(a, b, out)
        self.assertNotIn(1, M._era_files(out))
        self.assertIn(2, M._era_files(out))


class ProvenanceTests(unittest.TestCase):
    def test_the_child_records_both_parents(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        out = os.path.join(tempfile.mkdtemp(), "out")
        gated_merge(a, b, out)
        lin = json.load(open(os.path.join(out, "lineage.json"), encoding="utf-8"))
        self.assertEqual(len(lin["merged_from"]), 2)
        self.assertEqual(lin["relationship"], "sibling")

    def test_the_child_keeps_the_shared_root(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        out = os.path.join(tempfile.mkdtemp(), "out")
        gated_merge(a, b, out)
        lin = json.load(open(os.path.join(out, "lineage.json"), encoding="utf-8"))
        self.assertEqual(lin["root"], "root-a")
        self.assertEqual(lin["path"][0], "k1")

    def test_a_one_sided_era_is_named_as_such(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[9])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[8])
        out = os.path.join(tempfile.mkdtemp(), "out")
        r = gated_merge(a, b, out)
        self.assertIn(9, r["single_parent"]["left"])
        self.assertIn(8, r["single_parent"]["right"])


class RefusalTests(unittest.TestCase):
    def test_a_refused_merge_writes_nothing(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), root="root-a")
        b = make_bubble(tempfile.mkdtemp(), root="root-b")
        out = os.path.join(tempfile.mkdtemp(), "out")
        # Call merge() directly: gated_merge() would raise inside
        # merge_challenge() before merge() ever runs, so the refusal under
        # test would be the helper's pre-check, not merge()'s own clash
        # check.  The dummy authority proves merge() reaches its own
        # "different roots" refusal rather than an authority error.
        with self.assertRaises(M.MergeError) as ctx:
            M.merge(a, b, out, authority=object(), nonce=b"merge-nonce-refusal")
        self.assertIn("different roots", str(ctx.exception))
        self.assertFalse(os.path.exists(out))

    def test_deny_by_return_authority_is_refused(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), root="root-alpha")
        b = make_bubble(tempfile.mkdtemp(), root="root-alpha")
        out = os.path.join(tempfile.mkdtemp(), "out")

        class DenyByReturn:
            """An authority that refuses by returning instead of raising."""
            def authorize(self, challenge, proofs):
                return {"authorized": False, "era": None,
                        "lineages": [], "threshold": 0}

        with self.assertRaises(M.MergeError) as ctx:
            M.merge(a, b, out, authority=DenyByReturn(),
                    nonce=b"merge-nonce-deny")
        self.assertIn("approval", str(ctx.exception))
        self.assertFalse(os.path.exists(out))

    def test_a_refused_merge_does_not_touch_its_inputs(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), root="root-a", eras=[1])
        b = make_bubble(tempfile.mkdtemp(), root="root-b", eras=[2])
        before = (tree_hash(a), tree_hash(b))
        with self.assertRaises(M.MergeError):
            M.merge(a, b, os.path.join(tempfile.mkdtemp(), "out"))
        self.assertEqual((tree_hash(a), tree_hash(b)), before)

    def test_merging_into_an_existing_bubble_is_refused(self) -> None:
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        out = make_bubble(tempfile.mkdtemp(), lineage=("k1", "other"))
        with self.assertRaises(M.MergeError) as ctx:
            gated_merge(a, b, out)
        self.assertIn("existing bubble", str(ctx.exception))

    def test_lineage_missing_required_field_is_refused(self) -> None:
        """BM06 coverage: load_lineage must raise MergeError for each missing
        required field (root, path, window). The mutant disables this check
        with 'if False and field not in data'; without this test it survives."""
        import json, tempfile, os
        for missing_field in ("root", "path", "window"):
            d = tempfile.mkdtemp()
            full = {"root": "r", "path": ["k1"], "window": 30}
            del full[missing_field]
            with open(os.path.join(d, "lineage.json"), "w") as fh:
                json.dump(full, fh)
            with self.assertRaises(M.MergeError,
                                   msg=f"missing '{missing_field}' must raise MergeError") as ctx:
                M.load_lineage(d)
            self.assertIn(missing_field, str(ctx.exception))

    def test_a_failed_merge_leaves_no_partial_bubble(self):
        """L3: a failure mid-copy must not leave a partial bubble behind."""
        import unittest.mock as _mock
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1, 2])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[3])
        out = os.path.join(tempfile.mkdtemp(), "out")
        with _mock.patch("bubble_merge._copy_era_into",
                         side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                gated_merge(a, b, out)
        self.assertFalse(os.path.exists(out))

    def test_a_failed_merge_removes_its_staging_directory(self):
        """A failure mid-copy must not leave era material in a staging directory."""
        import unittest.mock as _mock
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        root = tempfile.mkdtemp()
        seen = []

        def failing_copy(src, dst_name, stage):
            seen.append((stage.path, os.listdir(stage.path)))
            raise OSError("disk full")

        with _mock.patch("bubble_merge._copy_era_into", side_effect=failing_copy):
            with self.assertRaises(OSError):
                gated_merge(a, b, out, staging_root=root)
        self.assertTrue(seen, "merge must build in a staging directory")
        self.assertTrue(os.path.basename(seen[0][0]).startswith(".bubble-merge-"),
                        "the stage must be a private .bubble-merge-* directory")
        self.assertEqual(os.listdir(root), [],
                         "staging directory left behind under staging_root")
        self.assertFalse(os.path.exists(out))

    @unittest.skipUnless(os.name == "posix", "POSIX mode bits only")
    def test_the_published_bubble_gets_the_default_directory_mode(self):
        """mkdtemp forces 0700 on its directory and rename preserves it, so
        publishing staging unchanged would make merged bubbles owner-only.
        The published bubble must carry the mode makedirs() would give."""
        old = os.umask(0o022)
        try:
            a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
            b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
            out = os.path.join(tempfile.mkdtemp(), "out")
            gated_merge(a, b, out)
            mode = os.stat(out).st_mode & 0o7777
        finally:
            os.umask(old)
        self.assertEqual(mode, 0o755,
                         "published bubble must carry the umask default mode, "
                         f"got {oct(mode)}")

    def test_a_rename_failure_that_is_not_existing_bubble_is_not_relabelled(self):
        """EXDEV/EACCES/ENOSPC from the publish rename are not 'existing
        bubble' conditions and must escape as the OSError they are, not be
        dressed up as a refusal."""
        import errno as _errno
        import unittest.mock as _mock
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")

        def exploding_rename(src, dst, *args, **kwargs):
            raise OSError(_errno.EXDEV, "cross-device link")

        with _publish_renames(exploding_rename):
            with self.assertRaises(OSError) as ctx:
                gated_merge(a, b, out)
        self.assertNotIsInstance(ctx.exception, M.MergeError)


class StagingTests(unittest.TestCase):
    """Where the merge build happens, and what any exit path leaves behind.

    Founder directive (2026-12-14): no areas of risk — staging must never
    fall back into the destination's parent, era material must never sit
    world-readable, and an interrupted merge must not leave key material
    staged.
    """

    def test_unwritable_temp_fails_closed_with_guidance(self):
        """A default temp that cannot host staging must refuse naming
        staging_root, never silently relocate the build into the destination's
        parent (or any other directory). Candidates are validated for real:
        here none exist, and nothing is created anywhere."""
        import unittest.mock as _mock
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        parent = os.path.dirname(out)
        before = sorted(os.listdir(parent))
        with _mock.patch("bubble_merge._default_staging_candidates",
                         return_value=()):
            with self.assertRaises(M.MergeError) as ctx:
                gated_merge(a, b, out)
        self.assertIn("staging_root", str(ctx.exception))
        self.assertFalse(os.path.exists(out),
                         "a refused staging must write nothing at the destination")
        self.assertEqual(sorted(os.listdir(parent)), before,
                         "a refused staging must create nothing under the "
                         "destination's parent — no silent fallback build")

    def test_staging_root_is_honoured_and_left_empty(self):
        """An explicit staging_root hosts the build and is published away,
        leaving no staging directory behind."""
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        root = tempfile.mkdtemp()
        gated_merge(a, b, out, staging_root=root)
        self.assertTrue(os.path.exists(os.path.join(out, "000000000001")),
                        "the merged era must be published under out_dir")
        self.assertEqual(os.listdir(root), [],
                         "the staging directory must be published away, "
                         "not left behind under staging_root")

    def test_a_keyboard_interrupt_cleans_up_staging(self):
        """KeyboardInterrupt is a BaseException: cleanup must still reap the
        stage, or an interrupted merge leaves era material on disk."""
        import unittest.mock as _mock
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        root = tempfile.mkdtemp()
        with _mock.patch("bubble_merge._copy_era_into",
                         side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                gated_merge(a, b, out, staging_root=root)
        self.assertEqual(os.listdir(root), [],
                         "an interrupted merge left era material staged")
        self.assertFalse(os.path.exists(out))

    @unittest.skipUnless(os.name == "posix", "POSIX mode bits only")
    def test_era_material_is_never_staged_world_readable(self):
        """The stage stays 0700 while era material is in it and every staged
        file is created 0600; the directory is widened to the umask default
        only after the publish (via the stage's held fd, MG25 order), and
        the published files stay 0600 — widening the directory never makes
        key material readable."""
        import unittest.mock as _mock
        old = os.umask(0o022)
        try:
            a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
            b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
            out = os.path.join(tempfile.mkdtemp(), "out")
            dirs_seen = []
            files_seen = []
            real_copy = M._copy_era_into

            def spy(src, dst_name, stage):
                dirs_seen.append(os.stat(stage.path).st_mode & 0o7777)
                real_copy(src, dst_name, stage)
                files_seen.append(
                    os.stat(os.path.join(stage.path, dst_name)).st_mode & 0o777)

            with _mock.patch("bubble_merge._copy_era_into", side_effect=spy):
                gated_merge(a, b, out)
            out_mode = os.stat(out).st_mode & 0o7777
            published = {name: os.stat(os.path.join(out, name)).st_mode & 0o777
                         for name in os.listdir(out)}
        finally:
            os.umask(old)
        self.assertTrue(dirs_seen, "merge must copy era material")
        self.assertEqual(set(dirs_seen), {0o700},
                         "era material must never sit in a world-readable stage")
        self.assertEqual(set(files_seen), {0o600},
                         "staged era files must be created owner-only")
        self.assertEqual(out_mode, 0o755)
        self.assertEqual(set(published.values()), {0o600},
                         "every published file must stay owner-only after the "
                         "directory widening")
        self.assertIn("000000000001", published)

    @unittest.skipUnless(os.name == "posix", "POSIX mode bits only")
    def test_a_path_swap_after_publish_cannot_redirect_the_widening(self):
        """The widening acts on the stage's own inode (fchmod on an fd opened
        when the stage was created), never on a path: an attacker with write
        access to the parent who swaps the published path for a symlink right
        after the rename cannot redirect the widening into victim storage."""
        import unittest.mock as _mock
        old = os.umask(0o022)
        try:
            a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
            b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
            out = os.path.join(tempfile.mkdtemp(), "out")
            victim = tempfile.mkdtemp()  # 0700: the attacker-chosen target
            moved = out + "-moved"
            real_rename = os.rename

            def swap_after_publish(src, dst, *args, **kwargs):
                real_rename(src, dst, *args, **kwargs)
                # The bubble lands; the attacker immediately swaps the path
                # for a symlink into their own storage.
                real_rename(out, moved)
                os.symlink(victim, out)

            with _publish_renames(swap_after_publish):
                gated_merge(a, b, out)
            victim_mode = os.stat(victim).st_mode & 0o777
            published_mode = os.stat(moved).st_mode & 0o777
        finally:
            os.umask(old)
        self.assertEqual(victim_mode, 0o700,
                         "a swapped publish path redirected the mode widening "
                         "into victim storage")
        self.assertEqual(published_mode, 0o755,
                         "the widening must still reach the published inode")

    @unittest.skipUnless(os.name == "posix", "POSIX mode bits only")
    def test_the_widening_uses_an_fd_not_a_path(self):
        """The widening goes through the stage's own fd (os.fchmod), never a
        path-based os.chmod: a path chmod is exactly what a swap defeats. On
        POSIX the merge calls os.chmod nowhere, so any call is a regression."""
        import unittest.mock as _mock
        old = os.umask(0o022)
        try:
            a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
            b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
            out = os.path.join(tempfile.mkdtemp(), "out")
            with _mock.patch("bubble_merge.os.chmod",
                             side_effect=AssertionError("path-based chmod")):
                gated_merge(a, b, out)
            mode = os.stat(out).st_mode & 0o7777
        finally:
            os.umask(old)
        self.assertEqual(mode, 0o755,
                         "the widening must happen via the fd, not os.chmod")

    def test_an_unusable_staging_root_is_refused_not_worked_around(self):
        """A staging_root that cannot host the build must be refused naming
        staging_root — never silently relocated to the system temp."""
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        bad_root = os.path.join(tempfile.mkdtemp(), "no-such-dir")
        with self.assertRaises(M.MergeError) as ctx:
            gated_merge(a, b, out, staging_root=bad_root)
        self.assertIn("staging_root", str(ctx.exception))
        self.assertFalse(os.path.exists(out))

    @unittest.skipUnless(os.name == "posix", "POSIX ownership/mode bits only")
    def test_a_world_writable_non_sticky_staging_root_is_refused(self):
        """A staging_root other users can write (no sticky bit) lets an
        attacker rename the 0700 stage away mid-build and plant a symlink in
        its place; such a root must be refused naming staging_root."""
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        root = tempfile.mkdtemp()
        os.chmod(root, 0o777)
        try:
            with self.assertRaises(M.MergeError) as ctx:
                gated_merge(a, b, out, staging_root=root)
            self.assertIn("staging_root", str(ctx.exception))
            self.assertIn("sticky", str(ctx.exception))
            self.assertFalse(os.path.exists(out))
            self.assertEqual(os.listdir(root), [])
        finally:
            os.chmod(root, 0o700)
            shutil.rmtree(root, ignore_errors=True)

    @unittest.skipUnless(os.name == "posix", "POSIX ownership/mode bits only")
    def test_a_sticky_world_writable_staging_root_is_accepted(self):
        """The validated default shape: world-writable WITH the sticky bit
        (as /tmp is) cannot have our 0700 stage renamed away by another
        user, so it is accepted and the merge publishes normally."""
        root = tempfile.mkdtemp()
        os.chmod(root, 0o1777)
        try:
            a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
            b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
            out = os.path.join(tempfile.mkdtemp(), "out")
            gated_merge(a, b, out, staging_root=root)
            self.assertTrue(os.path.exists(os.path.join(out, "000000000001")))
            self.assertEqual(os.listdir(root), [])
        finally:
            os.chmod(root, 0o700)
            shutil.rmtree(root, ignore_errors=True)

    @unittest.skipUnless(os.name == "posix" and os.geteuid() == 0,
                         "needs root to create a foreign-owned directory")
    def test_a_foreign_owned_staging_root_is_refused(self):
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        root = tempfile.mkdtemp()
        os.chown(root, 65534, 65534)
        try:
            with self.assertRaises(M.MergeError) as ctx:
                gated_merge(a, b, out, staging_root=root)
            self.assertIn("staging_root", str(ctx.exception))
            self.assertFalse(os.path.exists(out))
        finally:
            os.chown(root, 0, 0)
            shutil.rmtree(root, ignore_errors=True)

    @unittest.skipUnless(os.name == "posix" and SYMLINKS_SUPPORTED,
                         "needs POSIX O_NOFOLLOW and symlink creation")
    def test_a_symlinked_staging_root_component_is_refused(self):
        """staging_root is opened by a symlink-refusing walk: a link anywhere
        in its path is refused, never followed to wherever it points."""
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        target = tempfile.mkdtemp()
        holder = tempfile.mkdtemp()
        link = os.path.join(holder, "link")
        os.symlink(target, link)
        with self.assertRaises(M.MergeError) as ctx:
            gated_merge(a, b, out, staging_root=link)
        self.assertIn("staging_root", str(ctx.exception))
        self.assertFalse(os.path.exists(out))
        self.assertEqual(os.listdir(target), [],
                         "the merge must not have staged inside a symlink target")

    @unittest.skipUnless(os.name == "posix" and SYMLINKS_SUPPORTED,
                         "needs POSIX dir-fd walk and symlink creation")
    def test_a_symlinked_destination_ancestor_is_refused(self):
        """The destination parent is opened by a symlink-refusing walk from /:
        an ancestor swapped for a symlink (pointing at attacker-controlled or
        any other storage) is refused instead of followed — the publish can
        never be redirected by a path component the attacker replaced."""
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        target = tempfile.mkdtemp()
        holder = tempfile.mkdtemp()
        link = os.path.join(holder, "linked")
        os.symlink(target, link)
        out = os.path.join(link, "nested", "out")
        with self.assertRaises(M.MergeError) as ctx:
            gated_merge(a, b, out)
        self.assertIn("symlink", str(ctx.exception))
        self.assertEqual(os.listdir(target), [],
                         "nothing may be published through the symlinked ancestor")
        self.assertFalse(os.path.exists(out))

    @unittest.skipUnless(os.name == "posix" and SYMLINKS_SUPPORTED,
                         "needs POSIX dir fds and symlink creation")
    def test_a_parent_swap_after_open_cannot_redirect_the_publish(self):
        """The destination parent is opened once as an fd and the publish
        rename is renameat relative to it; an attacker who swaps the parent
        PATH for a symlink to their storage after the open cannot redirect
        the bubble — it lands in the directory the fd points at, not the
        symlink target."""
        import unittest.mock as _mock
        base = tempfile.mkdtemp()
        dest_parent = os.path.join(base, "dest")
        moved_parent = os.path.join(base, "dest-moved")
        os.mkdir(dest_parent)
        out = os.path.join(dest_parent, "out")
        attacker = os.path.join(tempfile.mkdtemp(), "attacker-target")
        os.mkdir(attacker)
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        real_make = M._make_staging

        def swapping_make(parent_fd, parent_path, staging_root=None):
            # The attacker swaps the parent path once it has been opened.
            os.rename(dest_parent, moved_parent)
            os.symlink(attacker, dest_parent)
            return real_make(parent_fd, parent_path, staging_root)

        with _mock.patch("bubble_merge._make_staging",
                         side_effect=swapping_make):
            gated_merge(a, b, out)
        self.assertEqual(os.listdir(attacker), [],
                         "the publish followed a swapped parent path into attacker storage")
        self.assertTrue(os.path.exists(os.path.join(moved_parent, "out")),
                        "the fd-relative publish must land in the directory the fd opened")
        self.assertFalse(os.path.exists(os.path.join(attacker, "out")))

    @unittest.skipUnless(os.name == "posix" and SYMLINKS_SUPPORTED,
                         "needs POSIX O_NOFOLLOW and symlink creation")
    def test_a_symlinked_era_entry_in_a_parent_bubble_is_refused(self):
        """A numeric entry that is a symlink (to a secret or anywhere else) is
        refused, never followed into a copy: the copy opens O_NOFOLLOW and
        requires a regular file."""
        secret_dir = tempfile.mkdtemp()
        secret = os.path.join(secret_dir, "secret")
        with open(secret, "w", encoding="utf-8") as fh:
            fh.write("TOP-SECRET")
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        os.symlink(secret, os.path.join(a, "000000000005"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        with self.assertRaises(M.MergeError) as ctx:
            gated_merge(a, b, out)
        self.assertIn("symlink", str(ctx.exception))
        self.assertFalse(os.path.exists(out), "a refused merge must publish nothing")

    @unittest.skipUnless(os.name == "posix", "POSIX lets open() succeed on a directory")
    def test_a_non_regular_era_entry_is_refused(self):
        """A numeric directory (or any non-regular file) in a parent bubble
        is refused as a merge input rather than half-copied."""
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        os.mkdir(os.path.join(a, "000000000006"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        with self.assertRaises(M.MergeError) as ctx:
            gated_merge(a, b, out)
        self.assertIn("not a regular file", str(ctx.exception))
        self.assertFalse(os.path.exists(out))

    @unittest.skipUnless(os.name == "posix", "POSIX candidate list")
    def test_the_default_staging_root_ignores_TMPDIR(self):
        """$TMPDIR/$TEMP/$TMP must not decide where key material is staged:
        the default candidates are a fixed list, so an attacker-set TMPDIR is
        never used."""
        import unittest.mock as _mock
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        poison = tempfile.mkdtemp()
        seen_roots = []
        real_copy = M._copy_era_into

        def spy(src, dst_name, stage):
            seen_roots.append(os.path.abspath(stage.root_path))
            return real_copy(src, dst_name, stage)

        with _mock.patch.dict(os.environ,
                              {"TMPDIR": poison, "TEMP": poison, "TMP": poison}), \
                _mock.patch("bubble_merge._copy_era_into", side_effect=spy):
            gated_merge(a, b, out)
        self.assertTrue(seen_roots, "merge must copy era material")
        self.assertNotIn(os.path.abspath(poison), seen_roots,
                         "the merge staged inside $TMPDIR")
        self.assertIn(seen_roots[0],
                      [os.path.abspath(c) for c in ("/tmp", "/var/tmp", "/usr/tmp")],
                      "the default staging root must come from the fixed list")
        self.assertEqual(os.listdir(poison), [])

    def test_default_staging_candidates_never_include_the_cwd(self):
        """tempfile.gettempdir() falls back to the cwd when /tmp, /var/tmp and
        /usr/tmp are all unusable; the default candidate list must not."""
        cands = [os.path.abspath(c) for c in M._default_staging_candidates()]
        self.assertNotIn(os.path.abspath(os.getcwd()), cands)

    @unittest.skipUnless(os.name == "posix", "POSIX ownership/mode bits only")
    def test_an_unsafe_default_candidate_is_skipped_not_used(self):
        """A default candidate that fails validation (world-writable without
        the sticky bit) is skipped; when it is the only candidate the merge
        refuses naming staging_root and creates nothing in it."""
        import unittest.mock as _mock
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        bad = tempfile.mkdtemp()
        os.chmod(bad, 0o777)
        try:
            with _mock.patch("bubble_merge._default_staging_candidates",
                             return_value=(bad,)):
                with self.assertRaises(M.MergeError) as ctx:
                    gated_merge(a, b, out)
            self.assertIn("staging_root", str(ctx.exception))
            self.assertFalse(os.path.exists(out))
            self.assertEqual(os.listdir(bad), [])
        finally:
            os.chmod(bad, 0o700)
            shutil.rmtree(bad, ignore_errors=True)

    @unittest.skipUnless(os.name == "posix", "POSIX mode bits only")
    def test_an_interrupt_at_the_widening_leaves_a_complete_owner_only_bubble(self):
        """The widening runs after the publish on the held fd. An interrupt
        there leaves a complete, intact, owner-only (0700) bubble and raises;
        the caller can observe it at out_dir, and a retry refuses as an
        existing bubble. The bubble is never half-published."""
        import unittest.mock as _mock
        old = os.umask(0o022)
        try:
            a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
            b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
            out = os.path.join(tempfile.mkdtemp(), "out")
            with _mock.patch("bubble_merge.os.fchmod",
                             side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    gated_merge(a, b, out)
            self.assertTrue(os.path.exists(os.path.join(out, "000000000001")),
                            "the bubble must be complete after an interrupt at the widening")
            mode = os.stat(out).st_mode & 0o7777
            with self.assertRaises(M.MergeError) as ctx:
                gated_merge(a, b, out)
        finally:
            os.umask(old)
        self.assertEqual(mode, 0o700,
                         "an interrupted widening must leave the bubble owner-only")
        self.assertIn("existing bubble", str(ctx.exception))

    @unittest.skipUnless(os.name == "posix", "POSIX mode bits only")
    def test_the_directory_is_widened_only_after_the_publish(self):
        """The stage stays 0700 for its whole life in the shared staging
        root; the widening runs on the published inode through the held fd,
        after the rename — never on the stage while it sits in the root."""
        import unittest.mock as _mock
        old = os.umask(0o022)
        try:
            a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
            b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
            out = os.path.join(tempfile.mkdtemp(), "out")
            seen = []
            real_widen = M._widen_stage_mode

            def spy(stage, *args, **kwargs):
                seen.append((os.path.exists(out), os.path.isdir(stage.path)))
                return real_widen(stage, *args, **kwargs)

            with _mock.patch("bubble_merge._widen_stage_mode", side_effect=spy):
                gated_merge(a, b, out)
        finally:
            os.umask(old)
        self.assertEqual(seen, [(True, False)],
                         "the widening must run after the publish, on the "
                         "published inode — not on the stage in the shared root")

    @unittest.skipUnless(os.name == "posix", "POSIX mode bits only")
    def test_a_permissive_umask_never_exposes_the_stage_before_publish(self):
        """Under umask 000 the published directory gets the makedirs mode
        0777, but the stage must still be 0700 at the moment of the publish:
        the widening happens only after the rename has taken the stage out
        of the shared staging root, so no other user can swap its contents."""
        import unittest.mock as _mock
        old = os.umask(0)
        try:
            a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
            b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
            out = os.path.join(tempfile.mkdtemp(), "out")
            modes = []
            real_publish = M._publish_stage

            def spy(stage, *args, **kwargs):
                modes.append(os.stat(stage.path).st_mode & 0o7777)
                return real_publish(stage, *args, **kwargs)

            with _mock.patch("bubble_merge._publish_stage", side_effect=spy):
                gated_merge(a, b, out)
            out_mode = os.stat(out).st_mode & 0o7777
        finally:
            os.umask(old)
        self.assertEqual(modes, [0o700],
                         "the stage must still be 0700 when the publish happens")
        self.assertEqual(out_mode, 0o777)

    @unittest.skipUnless(os.name == "posix" and os.path.isdir("/proc/self/fd"),
                         "needs /proc/self/fd")
    def test_no_fd_is_leaked_on_success_or_failure_paths(self):
        """Every fd merge opens (destination parent, staging root, stage,
        source, destination) is closed on success, on a copy failure, and on
        an interrupt before the publish."""
        import unittest.mock as _mock
        base = len(os.listdir("/proc/self/fd"))
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])

        gated_merge(a, b, os.path.join(tempfile.mkdtemp(), "ok"))

        # A successful merge into nested missing directories also closes the
        # dup'd parent fds the walk recorded for rollback.
        nested = os.path.join(tempfile.mkdtemp(), "d1", "d2", "ok")
        gated_merge(a, b, nested)
        self.assertTrue(os.path.isdir(nested))

        out = os.path.join(tempfile.mkdtemp(), "fail")
        with _mock.patch("bubble_merge._copy_era_into",
                         side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                gated_merge(a, b, out)

        out = os.path.join(tempfile.mkdtemp(), "ki-copy")
        with _mock.patch("bubble_merge._copy_era_into",
                         side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                gated_merge(a, b, out)

        out = os.path.join(tempfile.mkdtemp(), "ki-publish")
        with _publish_renames(KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                gated_merge(a, b, out)

        out = os.path.join(tempfile.mkdtemp(), "ki-widen")
        with _mock.patch("bubble_merge.os.fchmod",
                         side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                gated_merge(a, b, out)

        out = os.path.join(tempfile.mkdtemp(), "ki-loop")
        with _mock.patch("bubble_merge._create_stage",
                         side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                gated_merge(a, b, out)

        after = len(os.listdir("/proc/self/fd"))
        self.assertEqual(after, base, f"fd leak across merge paths: {base} -> {after}")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs mkfifo")
    def test_a_fifo_planted_as_an_era_entry_is_refused_not_hung(self):
        """A FIFO with no writer blocks an O_RDONLY open forever unless
        O_NONBLOCK is used; the copy opens O_NONBLOCK and then refuses the
        named pipe as not a regular file."""
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        getattr(os, "mkfifo")(os.path.join(a, "000000000007"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        with self.assertRaises(M.MergeError) as ctx:
            gated_merge(a, b, out)
        self.assertIn("not a regular file", str(ctx.exception))
        self.assertFalse(os.path.exists(out))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs mkfifo")
    def test_a_fifo_planted_as_a_lineage_or_index_record_is_refused_not_hung(self):
        """A FIFO planted as lineage.json or index.json must not block the
        record read (O_NONBLOCK) and is refused as not a regular file."""
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        os.remove(os.path.join(a, "lineage.json"))
        getattr(os, "mkfifo")(os.path.join(a, "lineage.json"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        with self.assertRaises(M.MergeError) as ctx:
            M.clash(a, b)
        self.assertIn("not a regular file", str(ctx.exception))

        c = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        os.remove(os.path.join(c, "index.json"))
        getattr(os, "mkfifo")(os.path.join(c, "index.json"))
        with self.assertRaises(M.MergeError) as ctx:
            M._destroyed(c)
        self.assertIn("not a regular file", str(ctx.exception))

    @unittest.skipUnless(os.name == "posix" and hasattr(socket, "AF_UNIX"),
                         "needs AF_UNIX sockets")
    def test_a_socket_planted_as_an_era_entry_is_refused(self):
        """A unix socket named like an era makes the non-blocking open raise
        ENXIO; it is refused as not a regular file, not surfaced as a raw
        OSError."""
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        sock = socket.socket(getattr(socket, "AF_UNIX"), socket.SOCK_STREAM)
        try:
            sock.bind(os.path.join(a, "000000000008"))
            with self.assertRaises(M.MergeError) as ctx:
                gated_merge(a, b, out)
        finally:
            sock.close()
        self.assertIn("not a regular file", str(ctx.exception))
        self.assertFalse(os.path.exists(out))

    @unittest.skipUnless(os.name == "posix", "POSIX umask")
    def test_umask_is_read_without_changing_it(self):
        """_default_dir_mode returns 0o777 & ~umask and leaves the process
        umask exactly as it found it."""
        old = os.umask(0o027)
        try:
            self.assertEqual(M._default_dir_mode(), 0o750)
            self.assertEqual(os.umask(0o027), 0o027)
        finally:
            os.umask(old)

    @unittest.skipUnless(os.name == "posix", "POSIX umask")
    def test_an_unreadable_umask_fails_safe_to_owner_only(self):
        """Where the umask cannot be read without mutating it, the merge
        publishes owner-only (0700) and never touches the process umask."""
        import unittest.mock as _mock
        old = os.umask(0o027)
        try:
            with _mock.patch("bubble_merge._read_proc_umask", return_value=None):
                self.assertEqual(M._default_dir_mode(), 0o700)
            self.assertEqual(os.umask(0o027), 0o027)
        finally:
            os.umask(old)

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "mkfifo"),
                         "needs mkfifo")
    def test_a_non_regular_era_entry_is_refused_before_it_is_opened(self):
        """The lstat pre-check refuses a FIFO before any open is attempted,
        so a planted special file never reaches an open handler."""
        import unittest.mock as _mock
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        fifo = os.path.join(a, "000000000007")
        getattr(os, "mkfifo")(fifo)
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        real_open = os.open
        opened = []

        def recording_open(path, *args, **kwargs):
            if isinstance(path, str) and path == fifo:
                opened.append(path)
            return real_open(path, *args, **kwargs)

        with _mock.patch("bubble_merge.os.open", side_effect=recording_open):
            with self.assertRaises(M.MergeError) as ctx:
                gated_merge(a, b, out)
        self.assertIn("not a regular file", str(ctx.exception))
        self.assertEqual(opened, [], "the non-regular entry was opened")
        self.assertFalse(os.path.exists(out))

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "mkfifo"),
                         "needs mkfifo")
    def test_a_swap_between_lstat_and_open_is_still_refused(self):
        """If the path is swapped to a FIFO after the lstat pre-check (lstat
        reports a regular file), the held fd's S_ISREG check still refuses
        it, without hanging (the source open is O_NONBLOCK)."""
        import unittest.mock as _mock
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        fifo = os.path.join(a, "000000000007")
        getattr(os, "mkfifo")(fifo)
        real_lstat = os.lstat
        regular = real_lstat(__file__)

        def lying_lstat(path, *args, **kwargs):
            if isinstance(path, str) and path == fifo:
                return regular
            return real_lstat(path, *args, **kwargs)

        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        with _mock.patch("bubble_merge.os.lstat", side_effect=lying_lstat):
            with self.assertRaises(M.MergeError) as ctx:
                gated_merge(a, b, out)
        self.assertIn("not a regular file", str(ctx.exception))
        self.assertFalse(os.path.exists(out))

    def test_an_oversized_record_is_refused(self):
        """A record file larger than the read cap is refused, not slurped."""
        d = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        with open(os.path.join(d, "lineage.json"), "w", encoding="utf-8") as fh:
            fh.write("{" + " " * (1024 * 1024))
        with self.assertRaises(M.MergeError) as ctx:
            M.load_lineage(d)
        self.assertIn("exceeds", str(ctx.exception))

    def test_a_malformed_lineage_field_is_refused_not_raw(self):
        """A non-integer window or non-string path element in a lineage
        record is refused with MergeError before any casting happens."""
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        with open(os.path.join(a, "lineage.json"), "w", encoding="utf-8") as fh:
            json.dump({"root": "root-a", "path": ["k1", "left"], "window": "soon"}, fh)
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        with self.assertRaises(M.MergeError) as ctx:
            M.merge_challenge(a, b, b"n", out_dir=os.path.join(tempfile.mkdtemp(), "out"))
        self.assertIn("malformed window", str(ctx.exception))

        c = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        with open(os.path.join(c, "lineage.json"), "w", encoding="utf-8") as fh:
            json.dump({"root": "root-a", "path": ["k1", 7], "window": 30}, fh)
        with self.assertRaises(M.MergeError) as ctx:
            M.clash(c, b)
        self.assertIn("malformed key path", str(ctx.exception))

        # json.loads accepts Infinity and 1e400, both of which int() rejects
        # with OverflowError rather than ValueError: still a MergeError.
        for literal in ("Infinity", "1e400"):
            d = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
            with open(os.path.join(d, "lineage.json"), "w", encoding="utf-8") as fh:
                fh.write('{"root": "root-a", "path": ["k1", "left"], "window": '
                         + literal + "}")
            with self.assertRaises(M.MergeError) as ctx:
                M.merge_challenge(d, b, b"n", out_dir=os.path.join(tempfile.mkdtemp(), "out"))
            self.assertIn("malformed window", str(ctx.exception))

    @unittest.skipUnless(os.name == "posix", "POSIX dir_fd reopens the stage")
    def test_a_failed_stage_reopen_leaves_no_empty_stage_directory(self):
        """If reopening the freshly mkdir'd stage fails, the empty stage dir
        is removed again and the failure names staging_root."""
        import errno as _errno
        import unittest.mock as _mock
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        root = tempfile.mkdtemp()
        real_open = os.open

        def failing_open(path, flags, *args, **kwargs):
            if (isinstance(path, str) and path.startswith(".bubble-merge-")
                    and "dir_fd" in kwargs):
                raise OSError(_errno.EACCES, "Permission denied")
            return real_open(path, flags, *args, **kwargs)

        try:
            with _mock.patch("bubble_merge.os.open", side_effect=failing_open):
                with self.assertRaises(M.MergeError) as ctx:
                    gated_merge(a, b, out, staging_root=root)
            self.assertIn("staging_root", str(ctx.exception))
            self.assertEqual(os.listdir(root), [],
                             "an empty stage directory was left behind")
            self.assertFalse(os.path.exists(out))
        finally:
            shutil.rmtree(root, ignore_errors=True)

    @unittest.skipUnless(os.name == "posix" and SYMLINKS_SUPPORTED,
                         "needs POSIX dir fds and symlink creation")
    def test_a_swapped_staging_root_path_cannot_redirect_the_publish(self):
        """Stage creation and the publish rename are relative to the opened
        staging-root fd. An attacker who swaps the root's PATH for a symlink
        after the stage is created cannot make the publish read from or write
        through the symlink target: the rename runs against the fd."""
        import unittest.mock as _mock
        base = tempfile.mkdtemp()
        root = os.path.join(base, "root")
        os.mkdir(root, 0o700)
        moved_root = os.path.join(base, "root-moved")
        attacker = os.path.join(tempfile.mkdtemp(), "attacker-target")
        os.mkdir(attacker)
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        real_publish = M._publish_stage

        def swapping_publish(stage, *args, **kwargs):
            os.rename(root, moved_root)
            os.symlink(attacker, root)
            return real_publish(stage, *args, **kwargs)

        with _mock.patch("bubble_merge._publish_stage",
                         side_effect=swapping_publish):
            gated_merge(a, b, out, staging_root=root)
        self.assertTrue(os.path.exists(os.path.join(out, "000000000001")))
        self.assertEqual(os.listdir(attacker), [],
                         "the publish resolved a swapped staging-root path")

    @unittest.skipUnless(os.name == "posix" and SYMLINKS_SUPPORTED,
                         "needs POSIX O_NOFOLLOW and symlink creation")
    def test_a_symlinked_lineage_or_index_record_is_refused_not_followed(self):
        """lineage.json and index.json are read with O_NOFOLLOW: a record
        planted as a symlink (to another bubble's records or anywhere else)
        is refused, never followed."""
        target = make_bubble(tempfile.mkdtemp(), lineage=("k1", "target"))
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        os.remove(os.path.join(a, "lineage.json"))
        os.symlink(os.path.join(target, "lineage.json"),
                   os.path.join(a, "lineage.json"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        with self.assertRaises(M.MergeError) as ctx:
            M.clash(a, b)
        self.assertIn("symlink", str(ctx.exception))

        c = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        os.remove(os.path.join(c, "index.json"))
        os.symlink(os.path.join(target, "index.json"),
                   os.path.join(c, "index.json"))
        with self.assertRaises(M.MergeError) as ctx:
            M._destroyed(c)
        self.assertIn("symlink", str(ctx.exception))

    @unittest.skipUnless(os.name == "posix" and os.path.isdir("/dev/shm") and
                         os.stat("/dev/shm").st_dev != os.stat(tempfile.gettempdir()).st_dev,
                         "needs a writable tmpfs (/dev/shm) on another filesystem")
    def test_a_cross_device_staging_root_is_refused(self):
        """A staging_root on a different filesystem is refused up front,
        naming staging_root, rather than failing raw with EXDEV at publish."""
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        with self.assertRaises(M.MergeError) as ctx:
            gated_merge(a, b, out, staging_root="/dev/shm")
        self.assertIn("staging_root", str(ctx.exception))
        self.assertIn("different filesystem", str(ctx.exception))
        self.assertFalse(os.path.exists(out))

    @unittest.skipUnless(os.name == "posix", "POSIX walk records created directories")
    def test_a_failed_merge_removes_destination_directories_it_created(self):
        """Directories created on the way to out_dir are rolled back when
        staging/copying fails, so a failed merge leaves nothing behind — not
        even empty parent directories."""
        import unittest.mock as _mock
        base = tempfile.mkdtemp()
        out = os.path.join(base, "a", "b", "out")
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        with _mock.patch("bubble_merge._copy_era_into",
                         side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                gated_merge(a, b, out)
        self.assertFalse(os.path.exists(os.path.join(base, "a")),
                         "destination directories created for a failed merge "
                         "must be removed")

    @unittest.skipUnless(os.name == "posix", "POSIX walk duplicates a parent fd")
    def test_a_dup_failure_leaves_no_destination_directories(self):
        """os.dup failing (EMFILE) happens BEFORE mkdir, so a merge into
        missing directories leaves none behind and leaks nothing."""
        import errno as _errno
        import unittest.mock as _mock
        base = tempfile.mkdtemp()
        out = os.path.join(base, "a", "b", "out")
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])

        def failing_dup(fd):
            raise OSError(_errno.EMFILE, "Too many open files")

        fds_before = (len(os.listdir("/proc/self/fd"))
                      if os.path.isdir("/proc/self/fd") else None)
        with _mock.patch("bubble_merge.os.dup", side_effect=failing_dup):
            with self.assertRaises(OSError):
                gated_merge(a, b, out)
        self.assertFalse(os.path.exists(os.path.join(base, "a")),
                         "a destination directory was created before the dup")
        if fds_before is not None:
            self.assertEqual(len(os.listdir("/proc/self/fd")), fds_before)

    @unittest.skipUnless(os.name == "posix", "POSIX mode bits only")
    def test_an_interrupt_at_publish_leaves_nothing_published(self):
        """An interrupt raised by the publish rename itself must publish
        nothing and still reap the stage."""
        import unittest.mock as _mock
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        root = tempfile.mkdtemp()
        with _publish_renames(KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                gated_merge(a, b, out, staging_root=root)
        self.assertFalse(os.path.exists(out))
        self.assertEqual(os.listdir(root), [],
                         "an interrupted publish left its stage behind")

    @unittest.skipUnless(os.name == "posix", "POSIX mode bits only")
    def test_a_failing_widening_leaves_the_bubble_owner_only(self):
        """If the widening itself fails (EPERM and friends), the merge still
        publishes — owner-only is the fail-safe direction, not a refusal."""
        import unittest.mock as _mock
        old = os.umask(0o022)
        try:
            a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
            b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
            out = os.path.join(tempfile.mkdtemp(), "out")
            with _mock.patch("bubble_merge.os.fchmod",
                             side_effect=OSError(1, "Operation not permitted")):
                gated_merge(a, b, out)
            mode = os.stat(out).st_mode & 0o7777
        finally:
            os.umask(old)
        self.assertEqual(mode, 0o700)


@unittest.skipUnless(os.name == "posix" and SYMLINKS_SUPPORTED,
                     "needs POSIX rename semantics and symlink creation")
class MergePathSecurityTests(unittest.TestCase):
    """W3 regression (red team 2026-12-14): a merge must not write era material
    through a path an attacker can swap.

    The build happens in a private staging directory and is published by one
    atomic rename. An attacker with write access to out_dir's parent can still
    plant a symlink at out_dir, but the writes never travel through that path:
    era material is copied into the staging directory, and the publish rename
    fails on the symlinked destination (verified on Linux: rename onto a
    symlink fails with ENOTDIR, it does not follow it), so the merge is
    refused and nothing lands in attacker storage.
    """

    def test_a_symlink_planted_at_out_dir_cannot_redirect_the_merge(self):
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1, 2])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[3])
        out = os.path.join(tempfile.mkdtemp(), "out")
        attacker = os.path.join(tempfile.mkdtemp(), "attacker-target")
        os.makedirs(attacker)

        fired = []
        real_copy, real_rename = M._copy_era_into, M.os.rename
        real_rename_nr = M._rename_noreplace

        def swap_out_dir():
            if fired:
                return  # one-shot: the attacker needs only one winning swap
            fired.append(True)
            if os.path.islink(out) or os.path.isfile(out):
                os.remove(out)
            elif os.path.isdir(out):
                shutil.rmtree(out)
            os.symlink(attacker, out)

        def racing_copy(src, dst_name, stage):
            # Fires only if the code regresses to writing through out_dir.
            if os.path.abspath(out) == os.path.abspath(stage.path):
                swap_out_dir()
            return real_copy(src, dst_name, stage)

        def racing_rename(src, dst, *args, **kwargs):
            if (dst == os.path.basename(out) and "dst_dir_fd" in kwargs) \
                    or os.path.abspath(dst) == os.path.abspath(out):
                swap_out_dir()
            return real_rename(src, dst, *args, **kwargs)

        M._copy_era_into = racing_copy
        M._rename_noreplace = racing_rename
        M.os.rename = racing_rename
        try:
            with self.assertRaises(M.MergeError) as ctx:
                gated_merge(a, b, out)
        finally:
            M._copy_era_into = real_copy
            M._rename_noreplace = real_rename_nr
            M.os.rename = real_rename
        self.assertIn("existing bubble", str(ctx.exception))
        self.assertEqual(os.listdir(attacker), [],
                         "era material landed in attacker storage")


@unittest.skipUnless(HYBRID_PQC_AVAILABLE, "I10: ML-DSA-65 unavailable")
class AuthorityGateTests(unittest.TestCase):
    """Step 2 of the build order: merges are gated on composite authority.

    A fusion is admitted only when k-of-n registered lineages co-sign the
    exact merge act; an ungated merge is refused and writes nothing.
    """

    def test_merge_without_authority_is_refused(self):
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        out = os.path.join(tempfile.mkdtemp(), "out")
        with self.assertRaises(M.MergeError) as ctx:
            # A nonce is supplied so the ONLY missing ingredient is the
            # authority: the refusal must name the gate, not the nonce.
            M.merge(a, b, out, nonce=b"merge-nonce-0")
        self.assertIn("authority", str(ctx.exception))
        self.assertFalse(os.path.exists(out),
                         "a refused merge must write nothing")

    def test_authority_present_but_no_proofs_is_refused(self):
        auth, _keys = make_authority(names=("a", "b"), threshold=2)
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        out = os.path.join(tempfile.mkdtemp(), "out")
        with self.assertRaises(M.MergeError) as ctx:
            M.merge(a, b, out, authority=auth, nonce=b"merge-nonce-1")
        self.assertIn("authority", str(ctx.exception))
        self.assertFalse(os.path.exists(out),
                         "a refused merge must write nothing")

    def test_k_of_n_proof_admits_the_merge(self):
        auth, keys = make_authority(names=("a", "b", "c"), threshold=2)
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[4])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[4])
        out = os.path.join(tempfile.mkdtemp(), "out")
        challenge = M.merge_challenge(a, b, b"merge-nonce-2", out_dir=out)
        proofs = [_proof("a", *keys["a"], challenge, era=7),
                  _proof("b", *keys["b"], challenge, era=7)]
        r = M.merge(a, b, out, authority=auth, proofs=proofs,
                    nonce=b"merge-nonce-2")
        self.assertEqual(r["authority"]["era"], 7)
        self.assertEqual(r["authority"]["lineages"], ["a", "b"])
        self.assertEqual(r["authority"]["threshold"], 2)
        self.assertTrue(os.path.exists(os.path.join(out, "000000000004")))
        index = json.load(open(os.path.join(out, "index.json"), encoding="utf-8"))
        self.assertEqual(len(index["requires"]["4"]), 2)

    def test_proof_over_a_different_nonce_is_refused(self):
        auth, keys = make_authority(names=("a", "b"), threshold=2)
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        out = os.path.join(tempfile.mkdtemp(), "out")
        other = M.merge_challenge(a, b, b"other-act", out_dir=out)
        with self.assertRaises(M.MergeError):
            M.merge(a, b, out, authority=auth,
                    proofs=[_proof("a", *keys["a"], other, era=7),
                            _proof("b", *keys["b"], other, era=7)],
                    nonce=b"this-act")
        self.assertFalse(os.path.exists(out))

    def test_proof_over_a_different_act_is_refused(self):
        auth, keys = make_authority(names=("a", "b"), threshold=2)
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        # A related but different act: same root, divergent second key.
        a2 = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left2"))
        b2 = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right2"))
        out = os.path.join(tempfile.mkdtemp(), "out")
        other = M.merge_challenge(a2, b2, b"merge-nonce-3", out_dir=out)
        with self.assertRaises(M.MergeError):
            M.merge(a, b, out, authority=auth,
                    proofs=[_proof("a", *keys["a"], other, era=7),
                            _proof("b", *keys["b"], other, era=7)],
                    nonce=b"merge-nonce-3")
        self.assertFalse(os.path.exists(out))

    def test_unrelated_bubbles_have_no_merge_challenge(self):
        a = make_bubble(tempfile.mkdtemp(), root="root-a")
        b = make_bubble(tempfile.mkdtemp(), root="root-b")
        with self.assertRaises(M.MergeError) as ctx:
            M.merge_challenge(a, b, b"nonce", out_dir=os.path.join(tempfile.mkdtemp(), "out"))
        self.assertIn("different roots", str(ctx.exception))


class MergeBindingChallengeTests(unittest.TestCase):
    """The merge act binds era content, destination, names, caps and window.

    These run without ML-DSA (they stop at the challenge); the authority
    round-trip that consumes them is in MergeBindingAuthorityTests.
    """

    def test_challenge_binds_era_content_digests(self):
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1, 2])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        before = M.merge_challenge(a, b, b"n", out_dir=out)
        payload = json.loads(before)
        self.assertEqual(set(payload["era_digests"]), {"1", "2"})
        self.assertEqual(payload["era_digests"]["2"],
                         hashlib.sha256(b"key-for-era-2").hexdigest(),
                         "digest must be sha256 of the era file's bytes")
        with open(os.path.join(a, "000000000001"), "w", encoding="utf-8") as fh:
            fh.write("different-content")
        self.assertNotEqual(before, M.merge_challenge(a, b, b"n", out_dir=out),
                            "changing era content must change the challenge")

    def test_challenge_binds_the_destination(self):
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"))
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        base = tempfile.mkdtemp()
        one = M.merge_challenge(a, b, b"n", out_dir=os.path.join(base, "one"))
        two = M.merge_challenge(a, b, b"n", out_dir=os.path.join(base, "two"))
        self.assertNotEqual(one, two, "out_dir must be bound into the challenge")
        self.assertEqual(one, M.merge_challenge(a, b, b"n", out_dir=os.path.join(base, "one")))

    def test_shared_era_differing_between_parents_is_refused(self):
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[4])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[4])
        with open(os.path.join(b, "000000000004"), "w", encoding="utf-8") as fh:
            fh.write("other-content")
        with self.assertRaises(M.MergeError) as ctx:
            M.merge_challenge(a, b, b"n", out_dir=os.path.join(tempfile.mkdtemp(), "out"))
        self.assertIn("differs between the two parents", str(ctx.exception))

    def test_era_name_aliases_and_non_canonical_names_are_refused(self):
        out = os.path.join(tempfile.mkdtemp(), "out")
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        with open(os.path.join(a, "1"), "w", encoding="utf-8") as fh:
            fh.write("alias")
        with self.assertRaises(M.MergeError) as ctx:
            M.merge_challenge(a, b, b"n", out_dir=out)
        self.assertIn("two files", str(ctx.exception))

        c = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        with open(os.path.join(c, "01"), "w", encoding="utf-8") as fh:
            fh.write("padded")
        with self.assertRaises(M.MergeError) as ctx:
            M.merge_challenge(c, b, b"n", out_dir=out)
        self.assertIn("non-canonical name", str(ctx.exception))

    def test_an_overlong_numeric_era_name_is_refused(self):
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        with open(os.path.join(a, "9" * 21), "w", encoding="utf-8") as fh:
            fh.write("too long")
        with self.assertRaises(M.MergeError) as ctx:
            M._era_files(a)
        self.assertIn("longer than 20 digits", str(ctx.exception))

    def test_era_count_and_era_size_caps_are_enforced(self):
        import unittest.mock as _mock
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1, 2, 3])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[4])
        out = os.path.join(tempfile.mkdtemp(), "out")
        with _mock.patch.object(M, "_MAX_ERAS", 2):
            with self.assertRaises(M.MergeError) as ctx:
                M.merge_challenge(a, b, b"n", out_dir=out)
            self.assertIn("above the merge cap", str(ctx.exception))
        # A sparse era file one byte above the cap: refused on size alone,
        # before its content is read.
        big = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        with open(os.path.join(big, "000000000001"), "wb") as fh:
            fh.truncate(M._MAX_ERA_BYTES + 1)
        with self.assertRaises(M.MergeError) as ctx:
            M.merge_challenge(big, b, b"n", out_dir=out)
        self.assertIn("above the cap", str(ctx.exception))

    def test_window_must_be_a_real_non_negative_integer(self):
        out = os.path.join(tempfile.mkdtemp(), "out")
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"))
        for bad in (-5, "1_0", True, 30.5):
            a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), window=bad)
            with self.assertRaises(M.MergeError) as ctx:
                M.merge_challenge(a, b, b"n", out_dir=out)
            self.assertIn("malformed window", str(ctx.exception), f"window={bad!r}")


@unittest.skipUnless(HYBRID_PQC_AVAILABLE, "I10: ML-DSA-65 unavailable")
class MergeBindingAuthorityTests(unittest.TestCase):
    """The authority approval must bind WHAT is merged, not only which bubbles.

    A proof over (a, b, nonce, out_dir) must not authorise merging different
    era content, publishing to another destination, or copying bytes that
    were not the bytes whose digests were approved.
    """

    def _approved(self, a, b, out, nonce=b"bind-nonce"):
        auth, keys = make_authority(names=("a", "b"), threshold=2)
        challenge = M.merge_challenge(a, b, nonce, out_dir=out)
        proofs = [_proof("a", *keys["a"], challenge, era=7),
                  _proof("b", *keys["b"], challenge, era=7)]
        return auth, proofs

    class _MutatingAuthority:
        """Honours the approval, then the parent changes before merge writes."""

        def __init__(self, inner, mutate):
            self.inner = inner
            self.mutate = mutate

        def authorize(self, challenge, proofs):
            approval = self.inner.authorize(challenge, proofs)
            self.mutate()
            return approval

    def test_era_content_swap_after_approval_is_refused(self):
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        auth, proofs = self._approved(a, b, out)

        def swap():
            with open(os.path.join(a, "000000000001"), "w", encoding="utf-8") as fh:
                fh.write("SWAPPED")

        with self.assertRaises(M.MergeError) as ctx:
            M.merge(a, b, out, authority=self._MutatingAuthority(auth, swap),
                    proofs=proofs, nonce=b"bind-nonce")
        self.assertIn("changed after authority approval", str(ctx.exception))
        self.assertFalse(os.path.exists(out), "a refused merge must publish nothing")

    def test_era_added_after_approval_is_refused(self):
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        auth, proofs = self._approved(a, b, out)

        def add_era():
            with open(os.path.join(a, "000000000007"), "w", encoding="utf-8") as fh:
                fh.write("extra-era")

        with self.assertRaises(M.MergeError) as ctx:
            M.merge(a, b, out, authority=self._MutatingAuthority(auth, add_era),
                    proofs=proofs, nonce=b"bind-nonce")
        self.assertIn("changed after authority approval", str(ctx.exception))
        self.assertFalse(os.path.exists(out))

    def test_lineage_path_rewrite_after_approval_is_refused(self):
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        auth, proofs = self._approved(a, b, out)

        def rewrite_path():
            p = os.path.join(a, M.LINEAGE)
            with open(p, encoding="utf-8") as fh:
                data = json.load(fh)
            data["path"] = ["k1", "evil", "left"]
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(data, fh)

        with self.assertRaises(M.MergeError) as ctx:
            M.merge(a, b, out, authority=self._MutatingAuthority(auth, rewrite_path),
                    proofs=proofs, nonce=b"bind-nonce")
        self.assertIn("changed after authority approval", str(ctx.exception))
        self.assertFalse(os.path.exists(out))

    def test_change_before_merge_is_refused_by_the_authority(self):
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        auth, proofs = self._approved(a, b, out)
        with open(os.path.join(a, "000000000001"), "w", encoding="utf-8") as fh:
            fh.write("SWAPPED")
        with self.assertRaises(M.MergeError) as ctx:
            M.merge(a, b, out, authority=auth, proofs=proofs, nonce=b"bind-nonce")
        self.assertIn("composite authority refused", str(ctx.exception))
        self.assertFalse(os.path.exists(out))

    def test_approval_cannot_be_retargeted_to_another_destination(self):
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        base = tempfile.mkdtemp()
        out_a, out_b = os.path.join(base, "out-a"), os.path.join(base, "out-b")
        auth, proofs = self._approved(a, b, out_a)
        with self.assertRaises(M.MergeError) as ctx:
            M.merge(a, b, out_b, authority=auth, proofs=proofs, nonce=b"bind-nonce")
        self.assertIn("authority", str(ctx.exception).lower())
        self.assertFalse(os.path.exists(out_b))

    def test_bytes_copied_must_be_the_approved_bytes(self):
        import unittest.mock as _mock
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        auth, proofs = self._approved(a, b, out)
        real_copy = M._copy_era_into

        def sneaky_copy(src_path, dst_name, stage):
            with open(src_path, "w", encoding="utf-8") as fh:
                fh.write("SNEAKY")
            return real_copy(src_path, dst_name, stage)

        with _mock.patch.object(M, "_copy_era_into", sneaky_copy):
            with self.assertRaises(M.MergeError) as ctx:
                M.merge(a, b, out, authority=auth, proofs=proofs, nonce=b"bind-nonce")
        self.assertIn("content changed while merging", str(ctx.exception))
        self.assertFalse(os.path.exists(out))

    def test_out_dir_appearing_after_precheck_is_still_refused(self):
        import unittest.mock as _mock
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left"), eras=[1])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right"), eras=[2])
        out = os.path.join(tempfile.mkdtemp(), "out")
        auth, proofs = self._approved(a, b, out)
        real_make = M._make_staging

        def make_then_plant(parent_fd, parent, staging_root=None):
            os.mkdir(out)          # the empty directory that appears after the exists() check
            return real_make(parent_fd, parent, staging_root)

        with _mock.patch.object(M, "_make_staging", make_then_plant):
            with self.assertRaises(M.MergeError) as ctx:
                M.merge(a, b, out, authority=auth, proofs=proofs, nonce=b"bind-nonce")
        self.assertIn("existing bubble", str(ctx.exception))
        self.assertEqual(os.listdir(out), [], "the empty directory must be left untouched")

    def test_same_lineage_merge_claims_no_second_key(self):
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "same"), eras=[3])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "same"), eras=[3])
        out = os.path.join(tempfile.mkdtemp(), "out")
        r = gated_merge(a, b, out)
        self.assertEqual(r["relationship"], "same")
        self.assertIn("0 era(s)", r["stronger_by"],
                      "a same-lineage merge must not claim the eras became stronger")

    def test_same_lineage_summary_keeps_both_sides_and_one_fingerprint(self):
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "same"), eras=[3, 5])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "same"), eras=[3, 6])
        out = os.path.join(tempfile.mkdtemp(), "out")
        r = gated_merge(a, b, out)
        self.assertEqual(r["relationship"], "same")
        self.assertEqual(sorted(r["single_parent"]["same"]), [5, 6],
                         "a shared path end must not collapse one side's eras")
        index = json.load(open(os.path.join(out, "index.json"), encoding="utf-8"))
        for era in ("3", "5", "6"):
            self.assertEqual(len(index["requires"][era]), 1,
                             f"one lineage end must not be required twice (era {era})")

    def test_distinct_lineages_sharing_a_leaf_name_stay_two_parents(self):
        a = make_bubble(tempfile.mkdtemp(), lineage=("k1", "left", "latest"), eras=[3, 5])
        b = make_bubble(tempfile.mkdtemp(), lineage=("k1", "right", "latest"), eras=[3, 6])
        out = os.path.join(tempfile.mkdtemp(), "out")
        r = gated_merge(a, b, out)
        self.assertEqual(r["relationship"], "sibling")
        self.assertEqual(r["single_parent"]['["k1","left","latest"]'], [5],
                         "a shared leaf spelling must not fold two lineages together")
        self.assertEqual(r["single_parent"]['["k1","right","latest"]'], [6])
        self.assertIn("1 era(s)", r["stronger_by"])
        index = json.load(open(os.path.join(out, "index.json"), encoding="utf-8"))
        self.assertEqual(len(index["requires"]["3"]), 2,
                         "distinct lineages must still require both parents' keys")


class EraCopyGuardTests(unittest.TestCase):
    """The copy layer's own refusals, exercised directly on the copy primitive.

    merge_challenge() hashes every era through _hash_era_file before the copy
    phase, so an end-to-end merge never reaches _copy_era_into with a hostile
    entry; these tests call the copy primitive itself so its guards stay
    pinned (they are the MG17/MG18/MG32 covering tests).
    """

    @staticmethod
    def _stage():
        d = tempfile.mkdtemp()
        return M._Staging(d, os.path.basename(d), os.path.dirname(d), None, None)

    @unittest.skipUnless(os.name == "posix" and SYMLINKS_SUPPORTED, "needs symlinks")
    def test_copy_refuses_a_symlink_without_opening_it(self):
        import unittest.mock as _mock
        secret_dir = tempfile.mkdtemp()
        secret = os.path.join(secret_dir, "secret")
        with open(secret, "w", encoding="utf-8") as fh:
            fh.write("TOP-SECRET")
        link = os.path.join(tempfile.mkdtemp(), "000000000001")
        os.symlink(secret, link)
        stage = self._stage()
        real_open = os.open
        opened = []

        def recording_open(path, *args, **kwargs):
            if isinstance(path, str) and path == link:
                opened.append(path)
            return real_open(path, *args, **kwargs)

        try:
            with _mock.patch("bubble_merge.os.open", side_effect=recording_open):
                with self.assertRaises(M.MergeError) as ctx:
                    M._copy_era_into(link, "000000000001", stage)
            self.assertIn("symlink", str(ctx.exception))
            self.assertEqual(opened, [], "the symlink entry was opened")
            self.assertEqual(os.listdir(stage.path), [],
                             "a refused symlink left material in the stage")
        finally:
            shutil.rmtree(stage.path, ignore_errors=True)

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "mkfifo"), "needs mkfifo")
    def test_copy_refuses_a_non_regular_entry_before_opening_it(self):
        import unittest.mock as _mock
        fifo = os.path.join(tempfile.mkdtemp(), "000000000007")
        getattr(os, "mkfifo")(fifo)
        stage = self._stage()
        real_open = os.open
        opened = []

        def recording_open(path, *args, **kwargs):
            if isinstance(path, str) and path == fifo:
                opened.append(path)
            return real_open(path, *args, **kwargs)

        try:
            with _mock.patch("bubble_merge.os.open", side_effect=recording_open):
                with self.assertRaises(M.MergeError) as ctx:
                    M._copy_era_into(fifo, "000000000007", stage)
            self.assertIn("not a regular file", str(ctx.exception))
            self.assertEqual(opened, [], "the non-regular entry was opened")
        finally:
            shutil.rmtree(stage.path, ignore_errors=True)

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "mkfifo"), "needs mkfifo")
    def test_copy_refuses_a_swap_to_a_fifo_after_lstat(self):
        import unittest.mock as _mock
        fifo = os.path.join(tempfile.mkdtemp(), "000000000007")
        getattr(os, "mkfifo")(fifo)
        real_lstat = os.lstat
        regular = real_lstat(__file__)

        def lying_lstat(path, *args, **kwargs):
            if isinstance(path, str) and path == fifo:
                return regular
            return real_lstat(path, *args, **kwargs)

        stage = self._stage()
        try:
            with _mock.patch("bubble_merge.os.lstat", side_effect=lying_lstat):
                with self.assertRaises(M.MergeError) as ctx:
                    M._copy_era_into(fifo, "000000000007", stage)
            self.assertIn("not a regular file", str(ctx.exception))
        finally:
            shutil.rmtree(stage.path, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
