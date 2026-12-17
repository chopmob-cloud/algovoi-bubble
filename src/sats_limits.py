# SPDX-License-Identifier: Apache-2.0
MAX_PATH_LEN = 260          # characters in the whole stored path
MAX_DEPTH = 32              # path segments
MAX_SEGMENT_BYTES = 255     # UTF-8 bytes in one segment
MAX_ARTEFACT_BYTES = 67108864
MAX_BLOCKS = 10000
MAX_LEDGER_BYTES = 268435456

class LimitError(ValueError):
    """Raised when a supplied value violates a defined limit."""
    pass

# Reserved device names (case‑insensitive)
_RESERVED_DEVICES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

def _segment_stem(segment: str) -> str:
    """
    Compute the Windows‑style stem of a path segment.

    1. Strip trailing spaces and dots.
    2. Take the part before the first dot (if any).
    3. Strip trailing spaces again.
    """
    # Step 1
    s = segment.rstrip(' .')
    # Step 2
    before_dot = s.split('.', 1)[0]
    # Step 3
    stem = before_dot.rstrip(' .')
    return stem

def is_device_name(segment: str) -> bool:
    """
    Return True if the segment resolves to a reserved device name.

    The check is case‑insensitive and follows the stem rules described above.
    """
    if not isinstance(segment, str):
        raise LimitError("segment must be a string")
    stem = _segment_stem(segment).upper()
    return stem in _RESERVED_DEVICES

def _raise():
    raise LimitError("path violates limits")

def check_path(p: str) -> str:
    """
    Validate a stored path according to the specification.

    Returns the original string unchanged if it passes all checks,
    otherwise raises LimitError.
    """
    # Type check – must be a str (bool is not a str)
    if not isinstance(p, str):
        _raise()

    # Empty string is not allowed
    if not p:
        _raise()

    # Global constraints
    if len(p) > MAX_PATH_LEN:
        _raise()
    if p[0] == '/' or p[0] == '~':
        _raise()
    if ':' in p:
        _raise()
    if '\\' in p:
        _raise()

    # Control characters check
    for ch in p:
        o = ord(ch)
        if o < 0x20 or o == 0x7f:
            _raise()

    # Split into segments
    segments = p.split('/')
    # No empty segment (covers leading/trailing slash and double slashes)
    if any(seg == '' for seg in segments):
        _raise()
    if len(segments) > MAX_DEPTH:
        _raise()

    for seg in segments:
        # Disallow '.' and '..' exactly
        if seg == '.' or seg == '..':
            _raise()
        # No trailing space or dot
        if seg[-1] in (' ', '.'):
            _raise()
        # UTF‑8 byte length per segment
        try:
            seg_bytes = seg.encode("utf-8")
        except UnicodeEncodeError:
            _raise()
        if not (1 <= len(seg_bytes) <= MAX_SEGMENT_BYTES):
            _raise()
        # Reserved device name check
        if is_device_name(seg):
            _raise()

    return p

def _check_int(value, max_allowed, name):
    if not isinstance(value, int) or isinstance(value, bool):
        raise LimitError(f"{name} must be an integer")
    if value < 0 or value > max_allowed:
        raise LimitError(f"{name} out of allowed range")

def check_artefact_size(n: int) -> None:
    """Validate artefact size."""
    _check_int(n, MAX_ARTEFACT_BYTES, "artefact size")

def check_block_count(n: int) -> None:
    """Validate block count."""
    _check_int(n, MAX_BLOCKS, "block count")

def check_ledger_size(n: int) -> None:
    """Validate ledger size."""
    _check_int(n, MAX_LEDGER_BYTES, "ledger size")
