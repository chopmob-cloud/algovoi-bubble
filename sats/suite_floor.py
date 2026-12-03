"""
suite_floor – server‑side suite floor policy.

The module defines the ordering of known suites and provides a thin policy wrapper
around a suite selector.  The selector decides which suite to use based on the
client and server offers; the policy then checks that the chosen suite meets a
minimum floor required by the operator.

Why a blank floor is refused
----------------------------
An empty string is not a valid suite name.  Treating it as “no floor” would hide
configuration errors – a typo that silently disables the floor would be
indistinguishable from an intentional omission.  Therefore a blank floor raises
`ValueError` before any selection is performed.

Why unknown names are refused before selection
----------------------------------------------
If the caller supplies a floor that is not part of `SUITE_ORDER`, the policy
cannot enforce any guarantee.  Accepting such a floor would effectively allow
any suite, which defeats the purpose of the gate.  Validation is performed
prior to invoking the selector so that a misspelled floor never reaches the
selection logic.
"""

from __future__ import annotations

from typing import Callable, Iterable, List, Sequence

# Weakest first, strongest last.
SUITE_ORDER: tuple[str, ...] = ("sats/0", "sats/1")


class FloorError(ValueError):
    """Raised when the selected suite is weaker than the configured floor."""
    pass


class NoCommonSuite(ValueError):
    """Raised by the default selector when client and server share no suite."""
    pass


def rank(suite: str) -> int:
    """
    Return the index of *suite* in :data:`SUITE_ORDER`.

    The function performs an exact match; any deviation (different case,
    surrounding whitespace, suffixes, etc.) raises ``ValueError``.
    """
    try:
        return SUITE_ORDER.index(suite)
    except ValueError as exc:
        raise ValueError(f"unknown suite {suite!r}") from exc


def _default_selector(
    client_suites: Sequence[str], server_suites: Sequence[str]
) -> str:
    """
    Return the first suite from *client_suites* that also appears in
    *server_suites*.

    If there is no overlap, raise :class:`NoCommonSuite`.
    """
    server_set = set(server_suites)
    for suite in client_suites:
        if suite in server_set:
            return suite
    raise NoCommonSuite("no common suite between client and server")


def select_with_floor(
    client_suites: Sequence[str],
    server_suites: Sequence[str],
    *,
    floor: str | None = None,
    selector: Callable[[Sequence[str], Sequence[str]], str] | None = None,
) -> str:
    """
    Choose a suite using *selector* and enforce a minimum *floor*.

    Parameters
    ----------
    client_suites, server_suites:
        Sequences of suite names offered by the client and server respectively.
        They are passed unchanged to the selector; the function never mutates
        them.

    floor:
        The minimum suite the server is willing to accept.  ``None`` disables
        the policy.  Any other value must be an exact member of
        :data:`SUITE_ORDER`; otherwise a ``ValueError`` is raised *before* the
        selector is called.  An empty string is also rejected for the same
        reason.

    selector:
        Callable that implements the actual selection algorithm.  If omitted,
        the built‑in default selector (client‑order preference) is used.

    Returns
    -------
    str
        The suite selected by *selector* if it meets the floor requirement.

    Raises
    ------
    ValueError
        If *floor* is ``None`` (no policy) – never raised.
        If *floor* is an empty string or not in :data:`SUITE_ORDER`.

    FloorError
        If the selected suite ranks lower than the floor.

    NoCommonSuite
        Propagated from the default selector when there is no overlap.

    Any exception raised by a custom *selector* propagates unchanged.
    """
    # Validate floor before any selector work.
    if floor is not None:
        if not isinstance(floor, str) or floor == "":
            raise ValueError("floor must be a non‑empty suite name or None")
        # Validation of known suite names.
        if floor not in SUITE_ORDER:
            raise ValueError(f"unknown floor suite {floor!r}")

    # Choose selector.
    if selector is None:
        selector = _default_selector

    # Perform selection.
    selected = selector(client_suites, server_suites)

    # If no floor policy, simply return the selector's answer.
    if floor is None:
        return selected

    # Enforce floor.
    sel_rank = rank(selected)
    floor_rank = rank(floor)
    if sel_rank < floor_rank:
        raise FloorError(f"selected suite {selected!r} is below floor {floor!r}")
    return selected
