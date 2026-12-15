# SPDX-License-Identifier: Apache-2.0
"""Bubbles clash, and related bubbles merge into a stronger one.

A bubble is an epoch store plus the key lineage that produced it. Two bubbles can only fuse when the
crypto says they may: their lineage records must share a root fingerprint (each record is
self-asserted metadata; what actually admits a merge is a k-of-n composite-authority approval over
the exact act computed by :func:`merge_challenge`, and the challenge binds both parents' roots,
both full lineage paths and their path ends, alive era numbers AND era content digests, tombstones, child window and destination).
Nothing about a merge is inferred from names, paths, or an operator's intention — an unrelated
bubble that asks to merge is refused and told why.

Merging follows the conservative rule, which is what makes the result stronger rather than weaker:

* **Destruction wins.** An era shredded in either parent stays shredded in the child. A merge can
  never resurrect data, in either direction.
* **A shared era needs both parents.** An era alive in both is recorded as requiring both lineages'
  keys, so breaking one parent alone reads nothing that is shared. One compromise is no longer enough.
* **Retention takes the minimum.** The child's window is the shorter of the two, so fusing cannot
  extend how long a replica stays readable.
* **Provenance is written down.** The child's lineage names both parents' fingerprints and the eras
  that only one of them held, so a later verifier can see exactly what the union contains.

This mirrors the biological envelope the design is named for: two envelopes that fuse share their
defences and inherit the stricter of their lifetimes, rather than pooling their weaknesses.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import secrets
import shutil
import stat
import sys
import tempfile

from composite_authority import AuthorityError

LINEAGE = "lineage.json"
INDEX = "index.json"

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_NOCTTY = getattr(os, "O_NOCTTY", 0)
_DIR_FD_SUPPORTED = os.name == "posix" and bool(_O_DIRECTORY and _O_NOFOLLOW)
_MAX_RECORD_BYTES = 1024 * 1024
# Resource bounds on what one merge will read from a parent bubble: a bubble
# with more eras than this, or an era file larger than this, is refused before
# the copy/hashing work can be turned into an out-of-memory or disk bomb.
_MAX_ERAS = 4096
_MAX_ERA_BYTES = 64 * 1024 * 1024

_SYSTEM_TEMP_CANDIDATES = ("/tmp", "/var/tmp", "/usr/tmp")


class MergeError(ValueError):
    """A merge that the key relationship does not permit, or a bubble that cannot prove itself."""


def _fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def _read_json_nofollow(path: str, what: str):
    """Read a JSON record from a bubble without following symlinks.

    Opened O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY and required to be a
    regular file: a lineage or index record planted as a symlink (to another
    bubble's records or to any other file) is refused, never followed; a
    FIFO cannot hang the open (O_NONBLOCK) and is refused as not regular;
    a device cannot become a controlling terminal (O_NOCTTY). The read is
    bounded to _MAX_RECORD_BYTES, and every parse or shape error surfaces as
    MergeError naming the record, never quoting its contents.
    """
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_NOCTTY | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise MergeError(f"{what} is a symlink — refusing to follow it") from exc
        raise MergeError(f"{what} is unreadable: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise MergeError(f"{what} is not a regular file")
        fh = os.fdopen(fd, "rb")
        fd = -1
        with fh:
            raw = fh.read(_MAX_RECORD_BYTES + 1)
        if len(raw) > _MAX_RECORD_BYTES:
            raise MergeError(
                f"{what} is unreadable: record exceeds {_MAX_RECORD_BYTES} bytes")
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise MergeError(f"{what} is unreadable: {exc}") from exc


def load_lineage(bubble_dir: str) -> dict:
    path = os.path.join(bubble_dir, LINEAGE)
    if not os.path.lexists(path):
        raise MergeError(f"no lineage record in {bubble_dir}: a bubble that cannot prove its key "
                         f"relationship cannot merge")
    data = _read_json_nofollow(path, f"lineage record in {bubble_dir}")
    if not isinstance(data, dict):
        raise MergeError(f"lineage record in {bubble_dir} is unreadable: not a JSON object")
    for field in ("root", "path", "window"):
        if field not in data:
            raise MergeError(f"lineage record in {bubble_dir} is missing '{field}'")
    if not isinstance(data["path"], list) or not data["path"]:
        raise MergeError(f"lineage record in {bubble_dir} names no key path")
    if not isinstance(data["root"], str) or not data["root"]:
        raise MergeError(f"lineage record in {bubble_dir} names no root")
    if not all(isinstance(p, str) and p for p in data["path"]):
        raise MergeError(f"lineage record in {bubble_dir} has a malformed key path")
    # The window must be a real non-negative JSON integer: not a bool, not a
    # string ("1_0" and "-5" are int()-parseable in Python but are not
    # windows), not a float (Infinity/1e400 have no int() reading).
    window = data["window"]
    if isinstance(window, bool) or not isinstance(window, int) or window < 0:
        raise MergeError(f"lineage record in {bubble_dir} has a malformed window")
    return data


def _era_int(value, what: str) -> int:
    """Strict non-negative era number: a JSON int (not bool) or an ASCII digit string."""
    if isinstance(value, bool):
        raise MergeError(f"{what} is malformed: {value!r}")
    if isinstance(value, int):
        era = value
    elif isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 20:
        era = int(value)
    else:
        raise MergeError(f"{what} is malformed: {value!r}")
    if era < 0:
        raise MergeError(f"{what} is malformed: {value!r}")
    return era


def _destroyed(bubble_dir: str) -> list:
    path = os.path.join(bubble_dir, INDEX)
    if not os.path.lexists(path):
        return []
    data = _read_json_nofollow(path, f"index in {bubble_dir}")
    if not isinstance(data, dict):
        raise MergeError(f"index in {bubble_dir} is unreadable: not a JSON object")
    raw = data.get("destroyed", [])
    if not isinstance(raw, list):
        raise MergeError(f"index in {bubble_dir} is unreadable: 'destroyed' is not a list")
    return sorted({_era_int(e, f"index in {bubble_dir} 'destroyed' entry") for e in raw})


def _era_files(bubble_dir: str) -> dict:
    """Map era number -> path for every era file in *bubble_dir*.

    An era file's name must be ASCII digits in canonical form: ``"<n>"`` or
    the 12-digit zero-padded ``"%012d"`` the merge itself writes.  Two names
    that alias the same era (``"1"`` and ``"000000000001"``) or a non-canonical
    spelling (``"01"``) are refused rather than silently letting listdir order
    pick one.  Non-digit names (README, notes) are not era files and are
    ignored.  A numeric name longer than 20 digits is refused: _era_int
    applies the same bound, so no era can be spelled that way.  A bubble
    above _MAX_ERAS eras is refused.
    """
    out = {}
    for name in sorted(os.listdir(bubble_dir)):
        if name in (LINEAGE, INDEX) or name.endswith(".tmp"):
            continue
        if not (name.isascii() and name.isdigit()):
            continue
        if len(name) > 20:
            raise MergeError(
                f"era entry {name[:24]!r} in {bubble_dir} has a numeric name "
                f"longer than 20 digits")
        era = int(name)
        if name != str(era) and name != f"{era:012d}":
            raise MergeError(
                f"era entry {name!r} in {bubble_dir} has a non-canonical name "
                f"(era {era} must be named '{era}' or '{era:012d}')")
        if era in out:
            raise MergeError(
                f"era {era} has two files in {bubble_dir}: "
                f"{os.path.basename(out[era])!r} and {name!r} — refusing an ambiguous parent")
        out[era] = os.path.join(bubble_dir, name)
    if len(out) > _MAX_ERAS:
        raise MergeError(
            f"bubble {bubble_dir} holds {len(out)} eras, above the merge cap of {_MAX_ERAS}")
    return out


def _default_staging_candidates() -> tuple:
    """Where merge staging may go by default — a fixed list, nothing else.

    POSIX: the conventional system temp directories, each validated by
    _validate_staging_root() (/tmp and its siblings are root-owned and
    sticky, so a local attacker cannot rename a 0700 stage away). The
    default never consults $TMPDIR/$TEMP/$TMP and never falls back to the
    cwd the way tempfile.gettempdir() can: an environment variable or a
    working directory must not decide where key material is staged.
    Non-POSIX hosts get the platform temp directory, still validated.
    """
    if os.name == "posix":
        return _SYSTEM_TEMP_CANDIDATES
    return (tempfile.gettempdir(),)


def _openat_nofollow_dir(dir_fd: int, comp: str) -> int:
    """openat one directory component, O_NOFOLLOW; classify a symlink refusal.

    Linux answers ENOTDIR (not ELOOP) when O_DIRECTORY|O_NOFOLLOW meets a
    symlink, so an ENOTDIR is re-checked with an lstat: a symlink becomes a
    clear ELOOP naming itself, anything else stays ENOTDIR.
    """
    try:
        return os.open(comp, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ENOTDIR:
            is_link = False
            try:
                is_link = stat.S_ISLNK(
                    os.stat(comp, dir_fd=dir_fd, follow_symlinks=False).st_mode)
            except OSError:
                is_link = False
            if is_link:
                raise OSError(errno.ELOOP, "path component is a symlink", comp) from exc
        raise


def _open_dir_nofollow(path: str, *, create: bool = False, created=None) -> int:
    """Open *path* as a directory fd without following any symlink.

    Walks from / one component at a time with O_DIRECTORY|O_NOFOLLOW
    relative to the already-verified parent fd: a component swapped for a
    symlink is refused (ELOOP) rather than followed, and a directory
    renamed away after it was opened cannot redirect later steps. With
    create=True, missing components are made with the makedirs default
    mode (0o777 & ~umask) relative to their parent fd; each one is appended
    to *created* as (dup of the parent fd, component name), so a caller can
    roll back the empty directories it made via dir_fd if the work fails.
    """
    fd = os.open("/", os.O_RDONLY | _O_DIRECTORY)
    try:
        for comp in path.split(os.sep):
            if not comp or comp == ".":
                continue
            try:
                nxt = _openat_nofollow_dir(fd, comp)
            except FileNotFoundError:
                if not create:
                    raise
                # Duplicate the parent fd BEFORE creating: if the dup fails
                # (EMFILE) or an interrupt lands, nothing was made yet. The
                # dup is closed on any failure, and recorded for rollback only
                # once mkdir has actually created the directory.
                target = created
                dup_parent = os.dup(fd) if target is not None else None
                try:
                    os.mkdir(comp, 0o777, dir_fd=fd)
                except FileExistsError:
                    pass
                else:
                    if target is not None and dup_parent is not None:
                        target.append((dup_parent, comp))
                        dup_parent = None
                finally:
                    if dup_parent is not None:
                        os.close(dup_parent)
                nxt = _openat_nofollow_dir(fd, comp)
            os.close(fd)
            fd = nxt
    except BaseException:
        os.close(fd)
        raise
    return fd


def _validate_staging_root(root: str, root_fd) -> None:
    """Refuse a staging root whose directory another user could swap.

    The root must be a directory owned by this user or root; if it is
    group- or world-writable it must carry the sticky bit (as /tmp does),
    or a local attacker could rename our 0700 stage away mid-build and
    plant a symlink in its place — copy writes would follow it into
    attacker storage. POSIX ownership/mode checks only: the non-POSIX host
    has no sticky-bit or uid model to check against.
    """
    try:
        st = os.fstat(root_fd) if root_fd is not None else os.stat(root)
    except OSError as exc:
        raise MergeError(
            f"staging_root {root!r} cannot host a staging directory: {exc}") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise MergeError(f"staging_root {root!r} is not a directory")
    if os.name == "posix":
        if st.st_uid not in (0, os.geteuid()):
            raise MergeError(
                f"staging_root {root!r} is owned by uid {st.st_uid}, not the "
                f"current user or root — another user's directory is not a "
                f"trusted staging location")
        mode = stat.S_IMODE(st.st_mode)
        if (mode & (stat.S_IWGRP | stat.S_IWOTH)) and not (mode & stat.S_ISVTX):
            raise MergeError(
                f"staging_root {root!r} is writable by other users without "
                f"the sticky bit — an attacker could swap the staging "
                f"directory mid-build; use a directory only you can write "
                f"(or a sticky one such as /tmp)")


class _Staging:
    """One merge's private 0700 build directory and the handles into it.

    POSIX: dir_fd is the stage's own directory fd (O_DIRECTORY|O_NOFOLLOW,
    created fd-relative under the validated root fd) and every write, the
    mode widening (fchmod on dir_fd) and the publish rename (renameat from
    root_fd) work through fds — nothing inside the stage is reached through
    a path an attacker could swap. Non-POSIX: the fds are None and the path
    is used, after the same root validation the platform allows.
    """

    __slots__ = ("path", "name", "root_path", "root_fd", "dir_fd")

    def __init__(self, path: str, name: str, root_path: str, root_fd, dir_fd) -> None:
        self.path = path
        self.name = name
        self.root_path = root_path
        self.root_fd = root_fd
        self.dir_fd = dir_fd


def _st_dev_of_stage(stage: _Staging) -> int:
    return (os.fstat(stage.dir_fd).st_dev if stage.dir_fd is not None
            else os.stat(stage.path).st_dev)


def _dest_dev(parent_fd, parent_path: str) -> int:
    return (os.fstat(parent_fd).st_dev if parent_fd is not None
            else os.stat(parent_path).st_dev)


def _discard_stage(stage: _Staging) -> None:
    """Remove the stage (and anything written into it) via the root's fd."""
    if stage.root_fd is not None:
        shutil.rmtree(stage.name, dir_fd=stage.root_fd, ignore_errors=True)
        return
    shutil.rmtree(stage.path, ignore_errors=True)


def _close_stage(stage: _Staging) -> None:
    for attr in ("dir_fd", "root_fd"):
        fd = getattr(stage, attr)
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
            setattr(stage, attr, None)


def _create_stage(root_path: str, root_fd, parent_fd, parent_path: str,
                  *, explicit: bool) -> _Staging:
    """Create the 0700 stage dir under the already-validated root."""
    stage = None
    created = None  # a stage name that was mkdir'd but not yet wrapped in _Staging
    try:
        if _DIR_FD_SUPPORTED:
            for _ in range(16):
                name = ".bubble-merge-" + secrets.token_hex(8)
                try:
                    os.mkdir(name, 0o700, dir_fd=root_fd)
                except FileExistsError:
                    continue
                created = name
                dir_fd = os.open(name, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW,
                                 dir_fd=root_fd)
                stage = _Staging(os.path.join(root_path, name), name, root_path,
                                 root_fd, dir_fd)
                break
            else:
                raise MergeError(
                    f"could not create a unique staging directory under "
                    f"staging_root {root_path!r}")
        else:
            name = ".bubble-merge-" + secrets.token_hex(8)
            path = os.path.join(root_path, name)
            os.mkdir(path, 0o700)
            created = name
            stage = _Staging(path, name, root_path, None, None)
        if _st_dev_of_stage(stage) != _dest_dev(parent_fd, parent_path):
            if explicit:
                raise MergeError(
                    f"staging_root {root_path!r} is on a different filesystem "
                    f"from the destination; the publish rename would fail with "
                    f"EXDEV — choose a staging_root on the destination's "
                    f"filesystem")
            raise MergeError(f"{root_path!r} is on a different filesystem from "
                             f"the destination")
        return stage
    except BaseException:
        if stage is not None:
            _discard_stage(stage)
            if stage.dir_fd is not None:
                try:
                    os.close(stage.dir_fd)
                except OSError:
                    pass
                stage.dir_fd = None
        elif created is not None:
            # mkdir'd but not yet wrapped: remove the empty directory we made
            try:
                if _DIR_FD_SUPPORTED:
                    os.rmdir(created, dir_fd=root_fd)
                else:
                    os.rmdir(os.path.join(root_path, created))
            except OSError:
                pass
        raise


def _make_staging(parent_fd, parent_path: str, staging_root: str | None = None) -> _Staging:
    """A private build directory for the merge, under a validated root.

    Era material is copied into the stage, never through *out_dir*, and
    published by one atomic rename. Default: the first candidate from
    _default_staging_candidates() that exists, validates, and is on the
    destination's filesystem. Explicit *staging_root*: exactly that
    directory, validated the same way (owned by us or root, sticky if
    group/world-writable, opened without following symlinks). There is no
    fallback of any kind: an unusable temp or staging_root is a fail-closed
    MergeError naming staging_root, never a silent relocation into the
    destination's parent, $TMPDIR, or the cwd.
    """
    if staging_root is not None:
        root = os.path.abspath(staging_root)
        root_fd = None
        try:
            if _DIR_FD_SUPPORTED:
                root_fd = _open_dir_nofollow(root)
            elif os.path.islink(root) or not os.path.isdir(root):
                raise MergeError(
                    f"the requested staging_root {root!r} cannot host a "
                    f"staging directory: not a directory")
            _validate_staging_root(root, root_fd)
            return _create_stage(root, root_fd, parent_fd, parent_path,
                                 explicit=True)
        except OSError as exc:
            if root_fd is not None:
                os.close(root_fd)
            raise MergeError(
                f"the requested staging_root {root!r} cannot host a staging "
                f"directory: {exc}") from exc
        except BaseException:
            if root_fd is not None:
                os.close(root_fd)
            raise
    reasons = []
    for cand in _default_staging_candidates():
        root_fd = None
        try:
            if _DIR_FD_SUPPORTED:
                root_fd = _open_dir_nofollow(cand)
            elif os.path.islink(cand) or not os.path.isdir(cand):
                raise MergeError("not a directory")
            _validate_staging_root(cand, root_fd)
            return _create_stage(cand, root_fd, parent_fd, parent_path,
                                 explicit=False)
        except MergeError as exc:
            if root_fd is not None:
                os.close(root_fd)
            reasons.append(f"{cand}: {exc}")
        except OSError as exc:
            if root_fd is not None:
                os.close(root_fd)
            reasons.append(f"{cand}: {exc}")
        except BaseException:
            if root_fd is not None:
                os.close(root_fd)
            raise
    detail = "; ".join(reasons) if reasons else "no candidate directories"
    raise MergeError(
        f"no usable system temp directory for merge staging ({detail}); pass "
        f"staging_root=<a directory only you can write, on the destination's "
        f"filesystem> to stage explicitly")


def _stage_open(stage: _Staging, name: str, flags: int, mode: int) -> int:
    """Open a file inside the stage, refusing symlinks and never following them."""
    if stage.dir_fd is not None:
        return os.open(name, flags | _O_NOFOLLOW, mode, dir_fd=stage.dir_fd)
    path = os.path.join(stage.path, name)
    if os.path.islink(path):
        raise MergeError(f"refusing to write through a symlink in the merge stage: {name}")
    return os.open(path, flags, mode)


def _write_stage_bytes(stage: _Staging, name: str, data: bytes) -> None:
    """Write a metadata file into the stage, created O_EXCL with mode 0600."""
    fd = _stage_open(stage, name,
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                     0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
    finally:
        if fd != -1:
            os.close(fd)


def _hash_era_file(src_path: str) -> str:
    """SHA-256 hex of one era file's bytes, read through a no-follow, bounded open.

    Mirrors the copy path's refusals (lstat pre-check, O_NOFOLLOW|O_NONBLOCK|
    O_NOCTTY open, held-fd S_ISREG, size cap) so hashing a hostile entry can
    never follow a link, hang on a FIFO or read unbounded data.
    """
    try:
        pre = os.lstat(src_path)
    except OSError as exc:
        raise MergeError(
            f"refusing to read era entry {src_path!r}: cannot inspect it: {exc}"
        ) from exc
    if stat.S_ISLNK(pre.st_mode):
        raise MergeError(
            f"refusing to read era entry {src_path!r}: it is a symlink — "
            f"a merge never follows links out of a parent bubble")
    if not stat.S_ISREG(pre.st_mode):
        raise MergeError(
            f"refusing to read era entry {src_path!r}: not a regular file "
            f"(special file)")
    if pre.st_size > _MAX_ERA_BYTES:
        raise MergeError(
            f"era entry {src_path!r} is {pre.st_size} bytes, above the cap of "
            f"{_MAX_ERA_BYTES}")
    flags = (os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_NOCTTY
             | getattr(os, "O_BINARY", 0))
    try:
        fd = os.open(src_path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise MergeError(
                f"refusing to read era entry {src_path!r}: it is a symlink — "
                f"a merge never follows links out of a parent bubble") from exc
        if exc.errno == errno.ENXIO:
            raise MergeError(
                f"refusing to read era entry {src_path!r}: not a regular file "
                f"(special file)") from exc
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise MergeError(
                f"refusing to read era entry {src_path!r}: not a regular file")
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_ERA_BYTES:
                raise MergeError(
                    f"era entry {src_path!r} exceeds the cap of {_MAX_ERA_BYTES} bytes")
            digest.update(chunk)
        return digest.hexdigest()
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _stage_file_digest(stage: _Staging, name: str) -> str:
    """SHA-256 hex of a file just written into the stage, read back through the stage fd."""
    fd = _stage_open(stage, name, os.O_RDONLY | getattr(os, "O_BINARY", 0), 0)
    try:
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_ERA_BYTES:
                raise MergeError(f"staged era {name} exceeds the cap of {_MAX_ERA_BYTES} bytes")
            digest.update(chunk)
        return digest.hexdigest()
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _verify_staged_era(stage: _Staging, era: int, digests: dict) -> None:
    """Require the bytes copied into the stage to hash to the approved digest.

    The approved digest comes from the authority-bound challenge; a source
    swapped after approval (or between the snapshot and the copy) makes the
    staged bytes hash differently and the merge is refused, stage discarded.
    """
    name = f"{era:012d}"
    actual = _stage_file_digest(stage, name)
    approved = digests.get(str(era))
    if actual != approved:
        raise MergeError(
            f"era {era} content changed while merging (staged {actual[:16]} != "
            f"approved {str(approved)[:16]}); the approved bytes were not the bytes copied")


def _copy_era_into(src_path: str, dst_name: str, stage: _Staging) -> None:
    """Copy one era file into the stage as a new 0600 regular file.

    An lstat pre-check refuses a symlink or any non-regular entry (FIFO,
    socket, device) BEFORE it is opened, so a planted special file never
    reaches its open handler's side effects. The source is then opened
    O_NOFOLLOW|O_NONBLOCK|O_NOCTTY and the held fd required to be regular
    (fstat): O_NONBLOCK means a FIFO swapped in between the lstat and the
    open cannot block the merge forever, O_NOCTTY stops a device becoming a
    controlling terminal, and a unix socket surfaces as ENXIO from the open
    and is refused as not regular. The destination is created
    O_CREAT|O_EXCL with mode 0600, so era contents stay owner-only inside
    the stage and in the published bubble regardless of the source file's
    mode or the umask. (The bubble directory keeps its makedirs default
    mode; the files inside it do not.)
    """
    try:
        pre = os.lstat(src_path)
    except OSError as exc:
        raise MergeError(
            f"refusing to copy era entry {src_path!r}: cannot inspect it: {exc}"
        ) from exc
    if stat.S_ISLNK(pre.st_mode):
        raise MergeError(
            f"refusing to copy era entry {src_path!r}: it is a symlink — "
            f"a merge never follows links out of a parent bubble")
    if not stat.S_ISREG(pre.st_mode):
        raise MergeError(
            f"refusing to copy era entry {src_path!r}: not a regular file "
            f"(special file)")
    flags = (os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_NOCTTY
             | getattr(os, "O_BINARY", 0))
    try:
        src_fd = os.open(src_path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise MergeError(
                f"refusing to copy era entry {src_path!r}: it is a symlink — "
                f"a merge never follows links out of a parent bubble") from exc
        if exc.errno == errno.ENXIO:
            raise MergeError(
                f"refusing to copy era entry {src_path!r}: not a regular file "
                f"(special file)") from exc
        raise
    dst_fd = -1
    try:
        if not stat.S_ISREG(os.fstat(src_fd).st_mode):
            raise MergeError(
                f"refusing to copy era entry {src_path!r}: not a regular file")
        dst_fd = _stage_open(stage, dst_name,
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | getattr(os, "O_BINARY", 0), 0o600)
        sf = os.fdopen(src_fd, "rb")
        src_fd = -1
        with sf:
            df = os.fdopen(dst_fd, "wb")
            dst_fd = -1
            with df:
                shutil.copyfileobj(sf, df)
    finally:
        for fd in (src_fd, dst_fd):
            if fd != -1:
                try:
                    os.close(fd)
                except OSError:
                    pass


def _prepare_destination(parent: str, created=None):
    """Open the destination's parent directory, creating missing components.

    POSIX returns a directory fd obtained by a symlink-refusing walk from /:
    a symlinked ancestor is refused (MergeError) rather than followed, so an
    attacker who swaps a path component cannot redirect the published bubble
    into their storage. Directories created by the walk are appended to
    *created* so the caller can roll them back when the merge fails before
    the publish. Non-POSIX returns None after makedirs.
    """
    if _DIR_FD_SUPPORTED:
        try:
            return _open_dir_nofollow(parent, create=True, created=created)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise MergeError(
                    f"refusing to publish into {parent!r}: a destination path "
                    f"component is a symlink — a merge never publishes "
                    f"through a symlinked destination ancestor") from exc
            if exc.errno == errno.ENOTDIR:
                raise MergeError(
                    f"refusing to publish into {parent!r}: a destination path "
                    f"component is not a directory") from exc
            raise
    os.makedirs(parent, exist_ok=True)
    return None


def _widen_stage_mode(stage: _Staging, out_path: str) -> None:
    """Give the published bubble the directory mode os.makedirs() would.

    Runs AFTER the atomic publish rename. POSIX: fchmod on the stage's OWN
    fd — the fd follows the inode, so it lands on the published bubble
    itself and a path swapped into out_path cannot redirect it at victim
    storage; the stage is therefore 0700 for its whole life inside the shared
    staging root, so a permissive umask cannot open a swap window. Non-POSIX
    hosts widen the published *out_path* directly. A widening that fails is
    swallowed: the merge still returns, with the bubble owner-only
    (fail-safe). An interrupt at the widening leaves a complete owner-only
    bubble the caller can observe at out_dir; a retry refuses as an existing
    bubble.
    """
    target = _default_dir_mode()
    if stage.dir_fd is not None:
        try:
            os.fchmod(stage.dir_fd, target)
        except OSError:
            pass  # a failed widening leaves the bubble owner-only
    else:
        try:
            os.chmod(out_path, target)
        except OSError:
            pass  # a failed widening leaves the bubble owner-only


def _rename_noreplace(src: str, dst: str, *, src_dir_fd=None, dst_dir_fd=None) -> None:
    """Rename *src* to *dst*, refusing (EEXIST) when *dst* already exists.

    Plain POSIX rename(2) silently replaces an EMPTY existing directory, so a
    directory that appears at out_dir between the pre-exists check and the
    publish would be overwritten.  On Linux libc's renameat2 with
    RENAME_NOREPLACE closes that window (the kernel refuses any existing
    destination entry: directory, file or symlink).  Where renameat2 is
    unavailable (ENOSYS/EINVAL, or a non-Linux platform) this falls back to
    os.rename — on Windows os.rename already refuses an existing destination;
    on other POSIX hosts the pre-exists check in merge() plus the EEXIST
    mapping in _publish_stage remain the guard.
    """
    if sys.platform.startswith("linux"):
        import ctypes

        try:
            libc = ctypes.CDLL(None, use_errno=True)
            renameat2 = libc.renameat2
        except (OSError, AttributeError):
            renameat2 = None
        if renameat2 is not None:
            at_fdcwd = -100
            rename_noreplace = 1
            renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                                  ctypes.c_char_p, ctypes.c_uint]
            renameat2.restype = ctypes.c_int
            sfd = at_fdcwd if src_dir_fd is None else src_dir_fd
            dfd = at_fdcwd if dst_dir_fd is None else dst_dir_fd
            rc = renameat2(sfd, os.fsencode(src), dfd, os.fsencode(dst),
                           rename_noreplace)
            if rc == 0:
                return
            err = ctypes.get_errno()
            if err not in (errno.ENOSYS, errno.EINVAL):
                raise OSError(err, os.strerror(err), src, None, dst)
    if src_dir_fd is not None and dst_dir_fd is not None:
        os.rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
    else:
        os.rename(src, dst)


def _publish_stage(stage: _Staging, out_name: str, out_dir: str,
                   out_path: str, parent_fd) -> None:
    """Publish the stage by one atomic rename, fd-relative on POSIX.

    renameat2(..., RENAME_NOREPLACE) between the already-verified directory
    fds (or os.rename where that flag is unavailable): both directories were
    opened by the symlink-refusing walk, so neither the destination's
    ancestors nor the staging root can be swapped under the rename, and a
    destination entry that exists — symlink, file, or even an EMPTY directory —
    is refused (EEXIST/ENOTDIR/ENOTEMPTY) rather than replaced. Only those
    errnos mean "existing bubble"; EXDEV, EACCES, ENOSPC, EIO and the rest
    escape raw.
    """
    try:
        if stage.root_fd is not None and parent_fd is not None:
            _rename_noreplace(stage.name, out_name,
                              src_dir_fd=stage.root_fd, dst_dir_fd=parent_fd)
        else:
            _rename_noreplace(stage.path, out_path)
    except OSError as exc:
        if exc.errno not in (errno.ENOTDIR, errno.EEXIST, errno.ENOTEMPTY):
            raise  # EXDEV, EACCES, ENOSPC, EIO ... are not "existing bubble"
        raise MergeError(
            f"refusing to merge into an existing bubble: {out_dir}") from exc


def _read_proc_umask():
    """The process umask from /proc/self/status, or None where unavailable."""
    try:
        with open("/proc/self/status", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("Umask:"):
                    return int(line.split()[1], 8)
    except (OSError, ValueError, IndexError):
        pass
    return None


def _default_dir_mode() -> int:
    """The mode os.makedirs() would give a new directory under this umask.

    mkdtemp() forces 0700 on its directory and rename() preserves the mode it
    finds, so publishing a staging directory unchanged would make merged
    bubbles owner-only, unlike bubbles created with makedirs(). On Linux the
    umask is read from /proc/self/status WITHOUT changing it, so there is no
    window with umask 0 and no way for an interrupt to leave the process
    umask altered. Where the umask cannot be read without changing it, the
    merge never guesses: it fails safe to owner-only (0700) rather than
    touch the process umask at all.
    """
    mask = _read_proc_umask()
    if mask is None:
        return 0o700  # fail safe: owner-only; the process umask is never mutated
    return 0o777 & ~mask


def clash(a_dir: str, b_dir: str) -> dict:
    """Read-only probe: is there a key relationship, and what kind? Writes nothing."""
    a, b = load_lineage(a_dir), load_lineage(b_dir)
    common = 0
    for x, y in zip(a["path"], b["path"]):
        if x != y:
            break
        common += 1
    if a["root"] != b["root"]:
        # Say which kind of "no" this is. "Different root" and "same root, divergent path" are
        # different facts about the estate, and a reader must not have to guess which one they got.
        return {"related": False, "kind": "unrelated", "common_prefix": 0,
                "reason": f"different roots: {a['root'][:16]} and {b['root'][:16]} — these bubbles "
                          f"descend from different keys and cannot merge"}
    if common == 0:
        return {"related": False, "kind": "unrelated", "common_prefix": 0,
                "reason": f"same root {a['root'][:16]} but no shared key on the path: "
                          f"{a['path'][0]!r} vs {b['path'][0]!r} — the lineages never meet"}
    if a["path"] == b["path"]:
        kind = "same"
    elif common == len(a["path"]) or common == len(b["path"]):
        kind = "ancestor"
    else:
        kind = "sibling"
    return {"related": True, "kind": kind, "common_prefix": common,
            "reason": f"shared root {a['root'][:12]}, {common} common key(s) on the path"}


def _merge_snapshot(a_dir: str, b_dir: str, nonce, out_dir: str) -> dict:
    """Read and bind every input the merge act depends on.

    The returned ``challenge`` bytes are the canonical challenge document:
    domain, nonce, both roots, both full lineage paths and their path ends, relationship, common prefix,
    the alive era numbers AND the SHA-256 of each alive era's content (read
    through _hash_era_file), the tombstoned eras, the child window, and the
    absolute destination path.  Two calls on an unchanged tree return
    byte-identical challenges; any change to lineage, tombstones, era names,
    era CONTENT, window, or destination changes them.  A shared era whose two
    parents' copies differ is refused: a merge never chooses between two
    contents it cannot tell apart.
    """
    a, b = load_lineage(a_dir), load_lineage(b_dir)
    rel = clash(a_dir, b_dir)
    if not rel["related"]:
        raise MergeError(f"no merge act to challenge: {rel['reason']}")
    if isinstance(nonce, str):
        nonce = nonce.encode("utf-8")
    if not isinstance(nonce, (bytes, bytearray)) or not nonce:
        raise MergeError("merge challenge requires a non-empty nonce (bytes or str)")
    if not isinstance(out_dir, str) or not out_dir:
        raise MergeError("merge challenge requires the destination out_dir (a non-empty path)")
    eras_a, eras_b = _era_files(a_dir), _era_files(b_dir)
    dead_a, dead_b = set(_destroyed(a_dir)), set(_destroyed(b_dir))
    # Destruction wins over possession: an era shredded in either parent is not copied from the other.
    dead = dead_a | dead_b
    alive_a = set(eras_a) - dead
    alive_b = set(eras_b) - dead
    shared = sorted(alive_a & alive_b)
    single_a = sorted(alive_a - alive_b)
    single_b = sorted(alive_b - alive_a)

    digests = {}
    for era in shared:
        digest_a = _hash_era_file(eras_a[era])
        digest_b = _hash_era_file(eras_b[era])
        if digest_a != digest_b:
            raise MergeError(
                f"shared era {era} differs between the two parents "
                f"({digest_a[:16]} != {digest_b[:16]}); refusing to choose "
                f"which content to merge")
        digests[str(era)] = digest_a
    for era in single_a:
        digests[str(era)] = _hash_era_file(eras_a[era])
    for era in single_b:
        digests[str(era)] = _hash_era_file(eras_b[era])

    window = min(a["window"], b["window"])
    payload = {
        "domain": "bubble-merge-authority-v1",
        "nonce": bytes(nonce).hex(),
        "roots": [a["root"], b["root"]],
        "paths": [list(a["path"]), list(b["path"])],
        "path_ends": [_fingerprint(a["path"][-1]), _fingerprint(b["path"][-1])],
        "relationship": rel["kind"],
        "common_prefix": rel["common_prefix"],
        "alive_eras": shared + single_a + single_b,
        "era_digests": digests,
        "tombstoned_eras": sorted(dead),
        "window": window,
        "out_dir": os.path.abspath(out_dir),
    }
    challenge = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False).encode("utf-8")
    return {
        "payload": payload, "challenge": challenge, "rel": rel,
        "a": a, "b": b, "eras_a": eras_a, "eras_b": eras_b,
        "dead_a": dead_a, "dead_b": dead_b, "dead": dead,
        "alive_a": alive_a, "alive_b": alive_b,
        "shared": shared, "single_a": single_a, "single_b": single_b,
        "digests": digests, "window": window,
    }


def merge_challenge(a_dir: str, b_dir: str, nonce, *, out_dir: str) -> bytes:
    """The canonical challenge for the merge act of (a_dir, b_dir) into *out_dir*.

    Signers and merge() must compute identical bytes: the challenge binds the
    exact act — both parents' roots, both full lineage paths and their path ends, the relationship,
    the alive era numbers and the SHA-256 content digest of every alive era,
    the tombstones, the child window, the caller's nonce and the destination
    path — so a proof obtained for one act cannot authorise a different act,
    a different destination, or different era content.  The era digests are
    read from the parents here and the staged bytes are re-checked against
    them after approval (merge()); a parent whose content changes after the
    challenge is signed is refused.

    Nothing here records or consumes nonces, so a caller that reuses one
    leaves proofs replayable for the life of that era; issue a fresh nonce
    per single-use act.
    """
    return _merge_snapshot(a_dir, b_dir, nonce, out_dir)["challenge"]


def merge(a_dir: str, b_dir: str, out_dir: str, *,
          authority=None, proofs=(), nonce=None, staging_root=None) -> dict:
    """Fuse two related bubbles into *out_dir*, gated on composite authority.

    Refuses, writing nothing, when the bubbles are unrelated or when no
    k-of-n authority approval is presented: an ungated fusion is not a
    merge this package admits ("1 ERA is not enough").

    The build happens in a private staging directory — the system temp, or
    *staging_root* when the caller vouches for one — and is published by a
    single atomic rename. There is no fallback that stages into the
    destination's parent.

    What is merged is exactly what the authority approved: the challenge
    binds every alive era's content digest and the destination path, the act
    is re-derived after ``authorize()`` and must still hash to the approved
    challenge bytes, and each era's staged bytes are re-hashed against the
    approved digest as they land.  A parent that changes in any bound way
    after approval is refused and the stage is discarded.
    """
    rel = clash(a_dir, b_dir)
    if not rel["related"]:
        raise MergeError(rel["reason"])
    if authority is None:
        raise MergeError(
            "merge requires composite authority approval (k-of-n co-signature "
            "over the merge act); an ungated fusion is refused")
    if nonce is None:
        raise MergeError("merge requires a nonce bound into the authority challenge")
    challenge = merge_challenge(a_dir, b_dir, nonce, out_dir=out_dir)
    try:
        approval = authority.authorize(challenge, proofs)
    except AuthorityError as exc:
        raise MergeError(f"composite authority refused the merge: {exc}") from exc
    if not isinstance(approval, dict) or approval.get("authorized") is not True:
        raise MergeError(
            "composite authority returned no approval record for the merge act")

    # Re-derive the act AFTER approval and require the same bytes: lineage,
    # tombstones, era names, era content digests, window and destination must
    # all still hash to the approved challenge.  Anything that moved in
    # between (a swapped era, a new tombstone, a retargeted out_dir) is
    # refused here, and the bytes copied below are re-verified against the
    # approved digests as they land in the stage.
    snap = _merge_snapshot(a_dir, b_dir, nonce, out_dir)
    if snap["challenge"] != challenge:
        raise MergeError(
            "merge inputs changed after authority approval; the approved challenge "
            "no longer describes this merge")
    a, b = snap["a"], snap["b"]
    rel = snap["rel"]
    eras_a, eras_b = snap["eras_a"], snap["eras_b"]
    dead_a, dead_b, dead = snap["dead_a"], snap["dead_b"], snap["dead"]
    shared, single_a, single_b = snap["shared"], snap["single_a"], snap["single_b"]
    tombstoned = sorted(dead)
    tombstoned_by = {str(e): sorted(n for n, d in (("a", dead_a), ("b", dead_b)) if e in d)
                     for e in tombstoned}

    if os.path.exists(out_dir):
        raise MergeError(f"refusing to merge into an existing bubble: {out_dir}")
    out_path = os.path.abspath(out_dir)
    parent = os.path.dirname(out_path)
    out_name = os.path.basename(out_path)
    parent_fd = None
    stage = None
    created_dirs = []
    try:
        # The destination's parent is opened by a symlink-refusing walk (a
        # symlinked ancestor is refused, not followed), and the build happens
        # in a private staging directory, never through out_dir: a symlink
        # planted at out_dir by an attacker with write access to its parent
        # cannot redirect the era writes, and the publish rename below fails
        # on it (verified on Linux: rename onto a symlink fails with ENOTDIR,
        # it does not follow it), so the merge refuses instead of writing
        # through.
        parent_fd = _prepare_destination(parent, created_dirs)
        stage = _make_staging(parent_fd, parent, staging_root)

        requires = {}
        for era in shared:
            _copy_era_into(eras_a[era], f"{era:012d}", stage)
            _verify_staged_era(stage, era, snap["digests"])
            fa = _fingerprint(a["path"][-1])
            fb = _fingerprint(b["path"][-1])
            requires[str(era)] = [fa] if a["path"] == b["path"] else [fa, fb]
        for era in single_a:
            _copy_era_into(eras_a[era], f"{era:012d}", stage)
            _verify_staged_era(stage, era, snap["digests"])
            requires[str(era)] = [_fingerprint(a["path"][-1])]
        for era in single_b:
            _copy_era_into(eras_b[era], f"{era:012d}", stage)
            _verify_staged_era(stage, era, snap["digests"])
            requires[str(era)] = [_fingerprint(b["path"][-1])]

        window = snap["window"]
        index = {"destroyed": tombstoned, "tombstoned_by": tombstoned_by,
                 "requires": requires, "window": window}
        _write_stage_bytes(stage, INDEX,
                           json.dumps(index, indent=2, sort_keys=True).encode("utf-8"))

        lineage = {
            "root": a["root"],
            "path": a["path"][: rel["common_prefix"]] + ["merge:" + _fingerprint(a["path"][-1] + b["path"][-1])],
            "window": window,
            "merged_from": [{"path": a["path"], "window": a["window"], "eras": sorted(eras_a)},
                            {"path": b["path"], "window": b["window"], "eras": sorted(eras_b)}],
            "relationship": rel["kind"],
        }
        _write_stage_bytes(stage, LINEAGE,
                           json.dumps(lineage, indent=2, sort_keys=True).encode("utf-8"))

        # Publish FIRST, then widen the published inode through the held fd:
        # the stage stays 0700 for its whole life in the shared staging root.
        _publish_stage(stage, out_name, out_dir, out_path, parent_fd)
        _widen_stage_mode(stage, out_path)
    except BaseException:
        # Any exit path reaps the stage: KeyboardInterrupt and SystemExit are
        # BaseExceptions, and an interrupted merge must not leave era material
        # sitting in a staging directory. Directories the merge created for
        # the destination are removed again (deepest first) through their
        # parent fds with rmdir, which only ever removes them while empty. The
        # fds are closed in the finally below on every path, publish included.
        if stage is not None:
            _discard_stage(stage)
        for pfd, comp in reversed(created_dirs):
            try:
                os.rmdir(comp, dir_fd=pfd)
            except OSError:
                pass  # not empty (or swapped): leave it
        raise
    finally:
        if stage is not None:
            _close_stage(stage)
        if parent_fd is not None:
            try:
                os.close(parent_fd)
            except OSError:
                pass
        for pfd, _comp in created_dirs:
            try:
                os.close(pfd)
            except OSError:
                pass

    # A "same" lineage is the same key on both sides: an era shared by two
    # copies of one lineage does NOT become stronger.  Only distinct lineage
    # ends can add a second required key.
    same_lineage = a["path"] == b["path"]
    shared_both = 0 if same_lineage else len(shared)
    end_a, end_b = str(a["path"][-1]), str(b["path"][-1])
    if same_lineage:
        single_parent = {end_a: sorted(single_a + single_b)}
    elif end_a != end_b:
        single_parent = {end_a: list(single_a), end_b: list(single_b)}
    else:
        # Distinct lineages whose path ends share a spelling: key by the full
        # path so neither parent's one-sided eras overwrite the other's.
        single_parent = {
            json.dumps(a["path"], separators=(",", ":")): list(single_a),
            json.dumps(b["path"], separators=(",", ":")): list(single_b)}
    return {"out_dir": out_dir, "relationship": rel["kind"], "window": window,
            "authority": approval,
            "shared": shared, "single_parent": single_parent,
            "tombstoned": tombstoned, "alive": sorted(shared + single_a + single_b),
            "stronger_by": f"{shared_both} era(s) now require both lineages' keys"}
