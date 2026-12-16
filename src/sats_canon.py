# SPDX-License-Identifier: Apache-2.0
import json
import math


class CanonError(ValueError):
    """Raised when JSON input or output violates strict canonical rules."""
    pass


def _check_no_surrogates(obj):
    """Recursively ensure that all strings can be UTF‑8 encoded.
    Raises CanonError if a lone surrogate (or any encoding problem) is found."""
    if isinstance(obj, str):
        try:
            obj.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CanonError(f"invalid string encoding: {exc}") from None
    elif isinstance(obj, dict):
        for key in obj:
            _check_no_surrogates(key)
            _check_no_surrogates(obj[key])
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _check_no_surrogates(v)


def dumps(obj) -> str:
    """Return the canonical JSON representation of *obj*.

    The output is byte‑identical to ``json.dumps(obj, sort_keys=True)`` with the
    default separators (', ' and ': ') and ``ensure_ascii=True``.
    Raises ``CanonError`` for NaN/Infinity, duplicate keys (handled elsewhere),
    or strings containing lone surrogates.
    """
    # Detect lone surrogates before delegating to json.dumps.
    try:
        _check_no_surrogates(obj)
    except RecursionError:
        raise CanonError("JSON nesting too deep") from None

    import json
    try:
        # ``allow_nan=False`` forces a ValueError for NaN/Infinity.
        return json.dumps(
            obj,
            sort_keys=True,
            ensure_ascii=True,
            allow_nan=False,
        )
    except (ValueError, TypeError) as exc:
        # json.dumps raises ValueError for NaN/Infinity, TypeError for other
        # non‑serialisable values – both are treated as canonical errors.
        raise CanonError(str(exc)) from None
    except RecursionError:
        raise CanonError("JSON nesting too deep") from None


def loads(text: str):
    """Parse *text* as strict JSON.

    - No duplicate object keys.
    - No NaN, Infinity, -Infinity literals.
    - No lone surrogate code points.
    - Top‑level must be a JSON object.
    """
    def object_pairs_hook(pairs):
        seen = set()
        for k, _ in pairs:
            if k in seen:
                raise CanonError(f"duplicate key: {k}")
            seen.add(k)
        return dict(pairs)

    def parse_constant(const):
        # ``const`` will be one of 'NaN', 'Infinity', '-Infinity'.
        raise CanonError(f"invalid constant: {const}")

    def parse_float(text):
        value = float(text)
        if not math.isfinite(value):
            raise CanonError(f"non-finite number: {text}")
        return value

    try:
        result = json.loads(
            text,
            object_pairs_hook=object_pairs_hook,
            parse_constant=parse_constant,
            parse_float=parse_float,
        )
    except json.JSONDecodeError as exc:
        raise CanonError(str(exc)) from None
    except RecursionError:
        raise CanonError("JSON nesting too deep") from None
    except CanonError:
        # Propagate our own errors unchanged.
        raise

    # Top‑level must be an object.
    if not isinstance(result, dict):
        raise CanonError("top level JSON value must be an object")

    # Detect lone surrogates in any string value.
    try:
        _check_no_surrogates(result)
    except RecursionError:
        raise CanonError("JSON nesting too deep") from None

    return result


def canonical_bytes(obj) -> bytes:
    """Encode the canonical JSON representation of *obj* as UTF‑8 bytes."""
    return dumps(obj).encode("utf-8")


def roundtrips(text: str) -> bool:
    """Return ``True`` iff ``text`` parses strictly and re‑dumps to exactly the same string."""
    try:
        obj = loads(text)
    except CanonError:
        return False
    try:
        regenerated = dumps(obj)
    except CanonError:
        return False
    return regenerated == text
