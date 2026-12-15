#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""merge_gate_mutation_check.py — prove each merge-authority guard is load-bearing.

For every guard the merge gate adds to bubble_merge.py, disable it with a
single-anchor mutation and require the covering test to fail; then restore the
exact bytes and require the file green again.  A guard whose mutation leaves
the suite green is reported MISSED (fail-open) and the run exits non-zero.

Anchors are byte-exact and asserted to occur exactly once, so a drifted
anchor is reported UNAPPLIED (unproven) rather than silently skipped.
__pycache__ is purged before every run and PYTHONDONTWRITEBYTECODE is set,
so a restored module is never shadowed by a stale .pyc holding the mutant.

Mirrors tools/authority_mutation_check.py.

Clauses deliberately NOT mutants:
- the nonce check inside merge() ("if nonce is None"): merge_challenge()
  enforces the same invariant one line later, so the early return is a
  defensive fast-fail no test can kill independently.
- the roots binding in merge_challenge(): clash() refuses unrelated bubbles
  before the gate, so related acts ALWAYS share a root; dropping b["root"]
  from the payload changes no observable behaviour (verified empirically —
  the mutant survived every covering test).  The clause stays as the
  documented act-binding contract; it is simply not pinable here.
- O_NONBLOCK on the era-copy source open and on the lineage/index record
  read (the FIFO hang guards): a mutant that drops O_NONBLOCK would BLOCK
  the covering tests forever instead of failing them, so they are pinned
  behaviourally (test_a_fifo_planted_as_an_era_entry_is_refused_not_hung,
  test_a_fifo_planted_as_a_lineage_or_index_record_is_refused_not_hung) and
  deliberately not mutated.
- The ENXIO mapping in _copy_era_into: after the lstat pre-check refuses
  every non-regular entry before it is opened, ENXIO is reachable only if
  the path is swapped to a socket between the lstat and the open — a race
  no deterministic test can win, so it stays an unmutated race guard.
- O_NOFOLLOW/O_EXCL on file opens inside the stage: the stage directory is
  itself 0700 and opened O_DIRECTORY|O_NOFOLLOW, so no actor can plant an
  entry in it; those flags are defence in depth that no test can fail.
- Several mutants are POSIX/root-runner mutants (MG17, MG18, MG19, MG20,
  MG21, MG22, MG23, MG24, MG25, MG26, MG27, MG28, MG29, MG30): the VM2 gate
  host runs the suite as root on POSIX, which is where their covering
  tests exercise the guards.
"""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "bubble_merge.py"
TESTFILE = "tests/test_bubble_merge.py"
PY = sys.executable
ENV = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")

# id, byte-exact old anchor, replacement, covering test node id
MUTATIONS = [
    {
        "id": "MG1-ungated-bypass",
        "old": b'    if authority is None:\n'
               b'        raise MergeError(\n'
               b'            "merge requires composite authority approval (k-of-n co-signature "\n'
               b'            "over the merge act); an ungated fusion is refused")',
        "new": b'    if False:  # MUT-UNGATED\n'
               b'        raise MergeError(\n'
               b'            "merge requires composite authority approval (k-of-n co-signature "\n'
               b'            "over the merge act); an ungated fusion is refused")',
        "test": "AuthorityGateTests::test_merge_without_authority_is_refused",
    },
    {
        "id": "MG2-authorize-bypass",
        "old": b'        approval = authority.authorize(challenge, proofs)',
        "new": b'        approval = {"authorized": True, "era": None,\n'
               b'                    "lineages": [], "threshold": 0}  # MUT-BYPASS',
        "test": "AuthorityGateTests::test_authority_present_but_no_proofs_is_refused",
    },
    {
        "id": "MG3-nonce-dropped",
        "old": b'        "nonce": bytes(nonce).hex(),',
        "new": b'        "nonce": "",  # MUT-NONCE',
        # The happy path is self-consistent under this mutant (both sides
        # compute the same nonce-free challenge), so the covering test is
        # the one that pins nonce binding: a proof over a different act.
        "test": "AuthorityGateTests::test_proof_over_a_different_nonce_is_refused",
    },
    {
        "id": "MG4-early-write",
        "old": b'    if authority is None:',
        "new": b'    os.makedirs(out_dir, exist_ok=True)  # MUT-EARLYWRITE\n'
               b'    if authority is None:',
        "test": "AuthorityGateTests::test_authority_present_but_no_proofs_is_refused",
    },
    {
        "id": "MG5-approval-unrecorded",
        "old": b'            "authority": approval,\n',
        "new": b'',
        "test": "AuthorityGateTests::test_k_of_n_proof_admits_the_merge",
    },
    {
        "id": "MG6-approval-check-bypass",
        "old": b'    if not isinstance(approval, dict) or approval.get("authorized") is not True:\n'
               b'        raise MergeError(\n'
               b'            "composite authority returned no approval record for the merge act")',
        "new": b'    pass  # MUT-APPROVAL-BYPASS',
        # merge() relies on authorize() raising AuthorityError to refuse; an
        # authority that refuses by returning {"authorized": False} must not
        # fail open.  Killing this mutant pins the deny-by-return guard.
        "test": "RefusalTests::test_deny_by_return_authority_is_refused",
    },
    {
        "id": "MG7-pathend-dropped",
        "old": b'        "paths": [list(a["path"]), list(b["path"])],\n        "path_ends": [_fingerprint(a["path"][-1]), _fingerprint(b["path"][-1])],',
        "new": b'        "paths": [[], []],  # MUT-PATHENDS\n        "path_ends": [],  # MUT-PATHENDS',
        "test": "AuthorityGateTests::test_proof_over_a_different_act_is_refused",
    },
    {
        # W3 regression mutants (red team 2026-12-14): the publish path must
        # build in a private staging directory and publish by one atomic
        # rename, so an attacker-planted symlink at out_dir cannot redirect
        # era material into attacker storage.
        "id": "MG8-direct-write-revert",
        "old": b'        stage = _make_staging(parent_fd, parent, staging_root)',
        "new": b'        os.makedirs(out_path, exist_ok=True); stage = _Staging(out_path, out_name, parent, None, None)  # MUT-DIRECTWRITE',
        "test": "MergePathSecurityTests::test_a_symlink_planted_at_out_dir_cannot_redirect_the_merge",
    },
    {
        "id": "MG9-no-mergeerror-conversion",
        "old": b'    except OSError as exc:\n'
               b'        if exc.errno not in (errno.ENOTDIR, errno.EEXIST, errno.ENOTEMPTY):\n'
               b'            raise  # EXDEV, EACCES, ENOSPC, EIO ... are not "existing bubble"\n'
               b'        raise MergeError(\n'
               b'            f"refusing to merge into an existing bubble: {out_dir}") from exc',
        "new": b'    except ZeroDivisionError:  # MUT-NOMERGEERROR\n'
               b'        raise',
        "test": "MergePathSecurityTests::test_a_symlink_planted_at_out_dir_cannot_redirect_the_merge",
    },
    {
        "id": "MG10-no-staging-cleanup",
        "old": b'        if stage is not None:\n'
               b'            _discard_stage(stage)\n'
               b'        for pfd, comp in reversed(created_dirs):',
        "new": b'        if stage is not None:\n'
               b'            pass  # MUT-NOCLEANUP\n'
               b'        for pfd, comp in reversed(created_dirs):',
        "test": "RefusalTests::test_a_failed_merge_removes_its_staging_directory",
    },
    {
        # Claude review item (2026-12-14): mkdtemp-style 0700 staging plus a
        # rename preserves 0700, so the publish step must restore the
        # makedirs default mode or merged bubbles become owner-only.  The
        # widening runs through the stage's own fd (fchmod) after the
        # publish (MG25 order), so era material is staged owner-only and
        # no path swap can redirect it.
        "id": "MG11-no-publish-mode-fix",
        "old": b'            os.fchmod(stage.dir_fd, target)',
        "new": b'            pass  # MUT-NOMODEFIX',
        "test": "RefusalTests::test_the_published_bubble_gets_the_default_directory_mode",
    },
    {
        # Claude review item (2026-12-14): only "existing bubble" errnos may be
        # dressed up as a refusal; EXDEV/EACCES/ENOSPC/EIO must escape raw.
        "id": "MG12-convert-any-rename-error",
        "old": b'        if exc.errno not in (errno.ENOTDIR, errno.EEXIST, errno.ENOTEMPTY):',
        "new": b'        if False:  # MUT-CONVERTANY',
        "test": "RefusalTests::test_a_rename_failure_that_is_not_existing_bubble_is_not_relabelled",
    },
    {
        # Founder directive (2026-12-14): no areas of risk — no silent
        # fallback of any kind.  When no default staging candidate can host
        # the build, the merge must refuse naming staging_root, never fall
        # back to the destination's parent.
        "id": "MG13-silent-parent-fallback",
        "old": b'        stage = _make_staging(parent_fd, parent, staging_root)',
        "new": b'        stage = _make_staging(parent_fd, parent, staging_root or parent)  # MUT-FALLBACK',
        "test": "StagingTests::test_unwritable_temp_fails_closed_with_guidance",
    },
    {
        # Founder directive (2026-12-14): cleanup must catch BaseException, or
        # a KeyboardInterrupt mid-copy leaves era material sitting in the
        # staging directory.
        "id": "MG14-cleanup-narrowed",
        "old": b'    except BaseException:\n'
               b'        # Any exit path reaps the stage: KeyboardInterrupt and SystemExit are\n'
               b'        # BaseExceptions, and an interrupted merge must not leave era material\n'
               b'        # sitting in a staging directory. Directories the merge created for\n'
               b'        # the destination are removed again (deepest first) through their\n'
               b'        # parent fds with rmdir, which only ever removes them while empty. The\n'
               b'        # fds are closed in the finally below on every path, publish included.\n'
               b'        if stage is not None:\n'
               b'            _discard_stage(stage)',
        "new": b'    except Exception:\n'
               b'        if stage is not None:\n'
               b'            _discard_stage(stage)  # MUT-EXCEPTIONONLY',
        "test": "StagingTests::test_a_keyboard_interrupt_cleans_up_staging",
    },
    {
        # Claude review item (2026-12-14): an explicit staging_root must be
        # honoured and validated — never silently ignored in favour of the
        # system temp.
        "id": "MG15-staging-root-ignored",
        "old": b'    if staging_root is not None:',
        "new": b'    if False:  # MUT-STAGINGROOT-IGNORED',
        "test": "StagingTests::test_an_unusable_staging_root_is_refused_not_worked_around",
    },
    {
        # Claude review item (2026-12-14): the widening must act on the
        # stage's inode via fd; os.chmod on a path can follow a swapped path
        # into victim storage.
        "id": "MG16-revert-to-path-chmod",
        "old": b'            os.fchmod(stage.dir_fd, target)',
        "new": b'            os.chmod(stage.path, target)  # MUT-PATHCHMOD',
        "test": "StagingTests::test_the_widening_uses_an_fd_not_a_path",
    },
    {
        # Claude review item (2026-12-14), repointed in round 5: the lstat
        # pre-check now refuses a symlink era entry before it is opened (a
        # link is never followed, nor exfiltrated). The O_NOFOLLOW flag on
        # the open stays as the race defence behind it.
        "id": "MG17-follow-era-symlink",
        "old": b'    if stat.S_ISLNK(pre.st_mode):\n'
               b'        raise MergeError(\n'
               b'            f"refusing to copy era entry {src_path!r}: it is a symlink \xe2\x80\x94 "\n',
        "new": b'    if False:  # MUT-FOLLOWLINK\n'
               b'        raise MergeError(\n'
               b'            f"refusing to copy era entry {src_path!r}: it is a symlink \xe2\x80\x94 "\n',
        "test": "EraCopyGuardTests::test_copy_refuses_a_symlink_without_opening_it",
    },
    {
        # Claude review item (2026-12-14), repointed in round 5 to the
        # held-fd check: if the path is swapped to a FIFO between the lstat
        # pre-check and the open, O_NONBLOCK lets the open return and the
        # fstat S_ISREG on the held fd still refuses it.
        "id": "MG18-non-regular-era-accepted",
        "old": b'        if not stat.S_ISREG(os.fstat(src_fd).st_mode):\n'
               b'            raise MergeError(\n'
               b'                f"refusing to copy era entry {src_path!r}: not a regular file")',
        "new": b'        if False:  # MUT-NONREGULAR\n'
               b'            raise MergeError(\n'
               b'                f"refusing to copy era entry {src_path!r}: not a regular file")',
        "test": "EraCopyGuardTests::test_copy_refuses_a_swap_to_a_fifo_after_lstat",
    },
    {
        # Claude review item (2026-12-14): a staging_root other users can
        # write without the sticky bit lets them swap the stage mid-build.
        "id": "MG19-sticky-check-removed",
        "old": b'        if (mode & (stat.S_IWGRP | stat.S_IWOTH)) and not (mode & stat.S_ISVTX):',
        "new": b'        if False:  # MUT-NOSTICKY',
        "test": "StagingTests::test_a_world_writable_non_sticky_staging_root_is_refused",
    },
    {
        # Claude review item (2026-12-14): a staging_root owned by another
        # user is not a trusted staging location.
        "id": "MG20-owner-check-removed",
        "old": b'        if st.st_uid not in (0, os.geteuid()):',
        "new": b'        if False:  # MUT-NOOWNER',
        "test": "StagingTests::test_a_foreign_owned_staging_root_is_refused",
    },
    {
        # Claude review item (2026-12-14): a symlinked destination ancestor
        # must be refused as a MergeError, never followed (and never escape as
        # a raw ELOOP mislabelled as something else).
        "id": "MG21-ancestor-symlink-unmapped",
        "old": b'            if exc.errno == errno.ELOOP:\n'
               b'                raise MergeError(\n'
               b'                    f"refusing to publish into {parent!r}: a destination path "\n'
               b'                    f"component is a symlink \xe2\x80\x94 a merge never publishes "\n'
               b'                    f"through a symlinked destination ancestor") from exc',
        "new": b'            if False:  # MUT-ANCESTOR-RAW\n'
               b'                raise MergeError(\n'
               b'                    f"refusing to publish into {parent!r}: a destination path "\n'
               b'                    f"component is a symlink \xe2\x80\x94 a merge never publishes "\n'
               b'                    f"through a symlinked destination ancestor") from exc',
        "test": "StagingTests::test_a_symlinked_destination_ancestor_is_refused",
    },
    {
        # Claude review item (2026-12-14): tempfile.gettempdir() falls back to
        # the cwd; the default candidate list must never include it.
        "id": "MG22-cwd-as-candidate",
        "old": b'    if os.name == "posix":\n        return _SYSTEM_TEMP_CANDIDATES',
        "new": b'    if os.name == "posix":\n        return _SYSTEM_TEMP_CANDIDATES + (os.getcwd(),)  # MUT-CWD-CANDIDATE',
        "test": "StagingTests::test_default_staging_candidates_never_include_the_cwd",
    },
    {
        # Claude review item (2026-12-14): $TMPDIR must not decide where key
        # material is staged.
        "id": "MG23-tmpdir-honoured",
        "old": b'    if os.name == "posix":\n        return _SYSTEM_TEMP_CANDIDATES',
        "new": b'    if os.name == "posix":\n        return (os.environ.get("TMPDIR") or "/tmp",)  # MUT-ENVTMPDIR',
        "test": "StagingTests::test_the_default_staging_root_ignores_TMPDIR",
    },
    {
        # Claude review item (2026-12-14): the publish rename must be
        # renameat between verified dir fds; a plain path rename follows a
        # swapped parent symlink into attacker storage.
        "id": "MG24-path-publish",
        "old": b'        if stage.root_fd is not None and parent_fd is not None:\n'
               b'            _rename_noreplace(stage.name, out_name,\n'
               b'                              src_dir_fd=stage.root_fd, dst_dir_fd=parent_fd)\n'
               b'        else:\n'
               b'            _rename_noreplace(stage.path, out_path)',
        "new": b'        os.rename(stage.path, out_path)  # MUT-PATHPUBLISH',
        "test": "StagingTests::test_a_parent_swap_after_open_cannot_redirect_the_publish",
    },
    {
        # Claude review round 3: the widening must run AFTER the publish on
        # the held fd — widening the stage while it sits in the shared root
        # (especially under a permissive umask) lets another user swap files.
        "id": "MG25-widen-before-publish",
        "old": b'        _publish_stage(stage, out_name, out_dir, out_path, parent_fd)\n'
               b'        _widen_stage_mode(stage, out_path)',
        "new": b'        _widen_stage_mode(stage, out_path)  # MUT-WIDENPREPUBLISH\n'
               b'        _publish_stage(stage, out_name, out_dir, out_path, parent_fd)',
        "test": "StagingTests::test_the_directory_is_widened_only_after_the_publish",
    },
    {
        # Claude review round 3: the stage fds (dir_fd, root_fd) must be
        # closed on every exit path.
        "id": "MG26-stage-fd-not-closed",
        "old": b'        if stage is not None:\n'
               b'            _close_stage(stage)',
        "new": b'        if stage is not None:\n'
               b'            pass  # MUT-NOCLOSEFD',
        "test": "StagingTests::test_no_fd_is_leaked_on_success_or_failure_paths",
    },
    {
        # Claude review round 3: the destination-parent fd must be closed.
        "id": "MG27-parent-fd-not-closed",
        "old": b'        if parent_fd is not None:\n'
               b'            try:\n'
               b'                os.close(parent_fd)\n'
               b'            except OSError:\n'
               b'                pass',
        "new": b'        if parent_fd is not None:\n'
               b'            pass  # MUT-NOPARENTFDCLOSE',
        "test": "StagingTests::test_no_fd_is_leaked_on_success_or_failure_paths",
    },
    {
        # Claude review round 3: Linux answers ENOTDIR (not ELOOP) for
        # O_DIRECTORY|O_NOFOLLOW on a symlink; the reclassification makes the
        # refusal name the symlink clearly.
        "id": "MG28-symlink-classification-dropped",
        "old": b'            if is_link:\n'
               b'                raise OSError(errno.ELOOP, "path component is a symlink", comp) from exc',
        "new": b'            if False:  # MUT-NOSYMLINKCLASS\n'
               b'                raise OSError(errno.ELOOP, "path component is a symlink", comp) from exc',
        "test": "StagingTests::test_a_symlinked_destination_ancestor_is_refused",
    },
    {
        # Claude review round 3: a real cross-device pair (/dev/shm vs /tmp)
        # makes the st_dev check testable — a cross-device staging_root must
        # be refused naming staging_root, not fail raw at the rename.
        "id": "MG29-cross-device-check-removed",
        "old": b'        if _st_dev_of_stage(stage) != _dest_dev(parent_fd, parent_path):',
        "new": b'        if False:  # MUT-NOSTDEVCHECK',
        "test": "StagingTests::test_a_cross_device_staging_root_is_refused",
    },
    {
        # Claude review round 3: lineage.json / index.json reads must not
        # follow symlinks.
        "id": "MG30-record-read-follows-symlink",
        "old": b'    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_NOCTTY | getattr(os, "O_BINARY", 0)\n'
               b'    try:\n'
               b'        fd = os.open(path, flags)',
        "new": b'    flags = os.O_RDONLY | _O_NONBLOCK | _O_NOCTTY | getattr(os, "O_BINARY", 0)  # MUT-READFOLLOW\n'
               b'    try:\n'
               b'        fd = os.open(path, flags)',
        "test": "StagingTests::test_a_symlinked_lineage_or_index_record_is_refused_not_followed",
    },
    {
        # Claude review round 4: malformed lineage fields were cast raw later.
        "id": "MG31-window-validation-removed",
        "old": b'    window = data["window"]\n'
               b'    if isinstance(window, bool) or not isinstance(window, int) or window < 0:\n'
               b'        raise MergeError(f"lineage record in {bubble_dir} has a malformed window")',
        "new": b'    window = data["window"]\n'
               b'    if False:  # MUT-NOWINDOWCHECK\n'
               b'        raise MergeError(f"lineage record in {bubble_dir} has a malformed window")',
        "test": "StagingTests::test_a_malformed_lineage_field_is_refused_not_raw",
    },
    {
        # Claude review round 4: a socket era entry surfaces ENXIO from the
        # non-blocking open; the refusal must name it not-regular, not raw.
        "id": "MG32-socket-rawerror",
        "old": b'    if not stat.S_ISREG(pre.st_mode):\n'
               b'        raise MergeError(\n'
               b'            f"refusing to copy era entry {src_path!r}: not a regular file "\n'
               b'            f"(special file)")\n',
        "new": b'    if False:  # MUT-SOCKETRAW\n'
               b'        raise MergeError(\n'
               b'            f"refusing to copy era entry {src_path!r}: not a regular file "\n'
               b'            f"(special file)")\n',
        "test": "EraCopyGuardTests::test_copy_refuses_a_non_regular_entry_before_opening_it",
    },
    {
        # Claude review round 5: an unreadable umask must fail safe to 0700,
        # never widen to the environment default.
        "id": "MG33-envwide-on-unreadable-umask",
        "old": b'    mask = _read_proc_umask()\n'
               b'    if mask is None:\n'
               b'        return 0o700  # fail safe: owner-only; the process umask is never mutated',
        "new": b'    mask = _read_proc_umask()\n'
               b'    if mask is None:\n'
               b'        return 0o777  # MUT-ENVWIDE',
        "test": "StagingTests::test_an_unreadable_umask_fails_safe_to_owner_only",
    },
    {
        # Claude review round 5: the record read must still require S_ISREG.
        "id": "MG34-record-isreg-removed",
        "old": b'        if not stat.S_ISREG(os.fstat(fd).st_mode):\n'
               b'            raise MergeError(f"{what} is not a regular file")',
        "new": b'        if False:  # MUT-RECORDREG\n'
               b'            raise MergeError(f"{what} is not a regular file")',
        "test": "StagingTests::test_a_fifo_planted_as_a_lineage_or_index_record_is_refused_not_hung",
    },
    {
        # Claude review round 5: the record read cap must refuse oversize.
        "id": "MG35-record-size-cap-removed",
        "old": b'        with fh:\n'
               b'            raw = fh.read(_MAX_RECORD_BYTES + 1)\n'
               b'        if len(raw) > _MAX_RECORD_BYTES:\n'
               b'            raise MergeError(\n'
               b'                f"{what} is unreadable: record exceeds {_MAX_RECORD_BYTES} bytes")',
        "new": b'        with fh:\n'
               b'            raw = fh.read()\n'
               b'        if False:  # MUT-NOCAP\n'
               b'            raise MergeError(\n'
               b'                f"{what} is unreadable: record exceeds {_MAX_RECORD_BYTES} bytes")',
        "test": "StagingTests::test_an_oversized_record_is_refused",
    },
    {
        # Claude review round 5: destination directories created by the walk
        # must be rolled back through the parent fd when a merge fails.
        "id": "MG36-rollback-removed",
        "old": b'        for pfd, comp in reversed(created_dirs):\n'
               b'            try:\n'
               b'                os.rmdir(comp, dir_fd=pfd)\n'
               b'            except OSError:\n'
               b'                pass  # not empty (or swapped): leave it',
        "new": b'        for pfd, comp in reversed(created_dirs):\n'
               b'            pass  # MUT-NOROLLBACK',
        "test": "StagingTests::test_a_failed_merge_removes_destination_directories_it_created",
    },
    {
        # Claude review round 5: the dup'd parent fds recorded for rollback
        # must be closed on every path.
        "id": "MG37-created-dup-fds-not-closed",
        "old": b'        for pfd, _comp in created_dirs:\n'
               b'            try:\n'
               b'                os.close(pfd)\n'
               b'            except OSError:\n'
               b'                pass',
        "new": b'        for pfd, _comp in created_dirs:\n'
               b'            pass  # MUT-NOCLOSEDUPS',
        "test": "StagingTests::test_no_fd_is_leaked_on_success_or_failure_paths",
    },
    {
        # Claude review round 5: a stage dir mkdir'd but whose reopen fails
        # must be rmdir'd again.
        "id": "MG38-stage-reopen-cleanup-removed",
        "old": b'        elif created is not None:\n'
               b'            # mkdir\'d but not yet wrapped: remove the empty directory we made\n'
               b'            try:\n'
               b'                if _DIR_FD_SUPPORTED:\n'
               b'                    os.rmdir(created, dir_fd=root_fd)\n'
               b'                else:\n'
               b'                    os.rmdir(os.path.join(root_path, created))\n'
               b'            except OSError:\n'
               b'                pass',
        "new": b'        elif created is not None:\n'
               b'            pass  # MUT-NOSTAGECLEANUP',
        "test": "StagingTests::test_a_failed_stage_reopen_leaves_no_empty_stage_directory",
    },
    {
        # Claude review round 6: the rollback parent fd must be duplicated
        # BEFORE mkdir so an EMFILE leaves no untracked directory behind.
        "id": "MG39-dup-after-mkdir",
        "old": b'                target = created\n'
               b'                dup_parent = os.dup(fd) if target is not None else None\n'
               b'                try:\n'
               b'                    os.mkdir(comp, 0o777, dir_fd=fd)\n'
               b'                except FileExistsError:\n'
               b'                    pass\n'
               b'                else:\n'
               b'                    if target is not None and dup_parent is not None:\n'
               b'                        target.append((dup_parent, comp))\n'
               b'                        dup_parent = None\n'
               b'                finally:\n'
               b'                    if dup_parent is not None:\n'
               b'                        os.close(dup_parent)',
        "new": b'                target = created\n'
               b'                try:\n'
               b'                    os.mkdir(comp, 0o777, dir_fd=fd)\n'
               b'                except FileExistsError:\n'
               b'                    pass\n'
               b'                else:\n'
               b'                    if target is not None:\n'
               b'                        target.append((os.dup(fd), comp))  # MUT-DUPAFTER',
        "test": "StagingTests::test_a_dup_failure_leaves_no_destination_directories",
    },
    # Claude full review 2026-12-14 findings 5 and 10: the authority approval
    # must bind era CONTENT and the destination, be re-checked after
    # authorize(), and the staged bytes must hash to the approved digests;
    # era names must be canonical and unique; era count and size are capped.
    {
        "id": "MG40-era-digest-dropped",
        "old": b'        "era_digests": digests,',
        "new": b'        "era_digests": {},  # MUT-NODIGESTS',
        "test": "MergeBindingChallengeTests::test_challenge_binds_era_content_digests",
    },
    {
        "id": "MG41-post-approval-recheck-removed",
        "old": b'    if snap["challenge"] != challenge:',
        "new": b'    if False:  # MUT-NOREAPPROVALCHECK',
        "test": "MergeBindingAuthorityTests::test_era_content_swap_after_approval_is_refused",
    },
    {
        "id": "MG42-staged-digest-unverified",
        "old": b'    if actual != approved:',
        "new": b'    if False:  # MUT-NOSTAGEDDIGEST',
        "test": "MergeBindingAuthorityTests::test_bytes_copied_must_be_the_approved_bytes",
    },
    {
        "id": "MG43-era-alias-accepted",
        "old": b'        if era in out:\n'
               b'            raise MergeError(\n'
               b'                f"era {era} has two files in {bubble_dir}: "',
        "new": b'        if False:  # MUT-ALIAS\n'
               b'            raise MergeError(\n'
               b'                f"era {era} has two files in {bubble_dir}: "',
        "test": "MergeBindingChallengeTests::test_era_name_aliases_and_non_canonical_names_are_refused",
    },
    {
        "id": "MG44-era-noncanonical-accepted",
        "old": b'        if name != str(era) and name != f"{era:012d}":\n'
               b'            raise MergeError(',
        "new": b'        if False:  # MUT-NONCANON\n'
               b'            raise MergeError(',
        "test": "MergeBindingChallengeTests::test_era_name_aliases_and_non_canonical_names_are_refused",
    },
    {
        "id": "MG45-era-count-cap-removed",
        "old": b'    if len(out) > _MAX_ERAS:',
        "new": b'    if False:  # MUT-NOERACAP',
        "test": "MergeBindingChallengeTests::test_era_count_and_era_size_caps_are_enforced",
    },
    {
        "id": "MG46-era-size-cap-removed",
        "old": b'    if pre.st_size > _MAX_ERA_BYTES:',
        "new": b'    if False:  # MUT-NOSIZECAP',
        "test": "MergeBindingChallengeTests::test_era_count_and_era_size_caps_are_enforced",
    },
    {
        "id": "MG47-era-overlong-name-ignored",
        "old": b'        if len(name) > 20:\n'
               b'            raise MergeError(',
        "new": b'        if False:  # MUT-OVERLONGNAME\n'
               b'            raise MergeError(',
        "test": "MergeBindingChallengeTests::test_an_overlong_numeric_era_name_is_refused",
    },
]


def purge_pycache():
    for cache in (ROOT / "src").rglob("__pycache__"):
        for f in cache.glob("bubble_merge*.pyc"):
            try:
                f.unlink()
            except FileNotFoundError:
                pass


def run_pytest(node):
    purge_pycache()
    target = TESTFILE if not node else f"{TESTFILE}::{node}"
    r = subprocess.run(
        [PY, "-m", "pytest", target, "-q"],
        cwd=str(ROOT), env=ENV, capture_output=True, text=True,
        encoding="utf-8", errors="replace",
    )
    return r.returncode, (r.stdout + r.stderr)


def main():
    orig = SRC.read_bytes()
    results = []

    # Control: the unmutated file must be fully green, else nothing below means anything.
    rc, out = run_pytest("")
    control_green = rc == 0 and "failed" not in out.lower()
    print(f"[control] unmutated merge suite rc={rc} green={control_green}")
    if not control_green:
        print(out[-2000:])
        print("CONTROL FAILED — abort")
        return 2

    for m in MUTATIONS:
        cnt = orig.count(m["old"])
        if cnt != 1:
            results.append({"id": m["id"], "state": "UNAPPLIED",
                            "count": cnt, "test": m["test"]})
            print(f"[{m['id']}] UNAPPLIED (anchor count={cnt})")
            continue
        mutated = orig.replace(m["old"], m["new"])
        SRC.write_bytes(mutated)
        try:
            rc, out = run_pytest(m["test"])
        finally:
            SRC.write_bytes(orig)
        caught = rc != 0 and "failed" in out.lower()
        tail = [ln for ln in out.strip().splitlines() if ln.strip()][-3:]
        state = "CAUGHT" if caught else "MISSED"
        results.append({"id": m["id"], "state": state, "rc": rc,
                        "test": m["test"], "tail": tail})
        print(f"[{m['id']}] {state} (rc={rc})")

    # Prove the restore is byte-identical, and the restored tree is green.
    restored = SRC.read_bytes() == orig
    rc, out = run_pytest("")
    restored_green = rc == 0 and "failed" not in out.lower()
    print(f"[restore] byte-identical={restored} green={restored_green}")

    caught = sum(1 for r in results if r["state"] == "CAUGHT")
    total = len(MUTATIONS)
    missed = [r["id"] for r in results if r["state"] != "CAUGHT"]
    print(f"\nSUMMARY: {caught}/{total} caught; missed/unapplied={missed}")

    log = {
        "control_green": control_green, "restored_identical": restored,
        "restored_green": restored_green, "caught": caught, "total": total,
        "missed": missed, "results": results,
    }
    out_path = ROOT / "merge-gate-mutation-result.json"
    out_path.write_text(json.dumps(log, indent=2))

    ok = caught == total and restored and restored_green and control_green
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())