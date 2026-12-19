# SPDX-License-Identifier: Apache-2.0
"""Declared-topology policy for threshold custody ceremonies.

This module is deliberately a policy lint, not a cryptographic proof. It
canonicalises declared host names, reports the effective threshold of a
custodian set, and refuses ceremonies whose claim of separation is
contradicted by the declaration. An attacker who can rewrite the declaration
can lie to it; the ceremony layer must authenticate custodian domains.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Iterable


class TopologyError(ValueError):
    """Raised when a declared custodian topology is malformed or insufficient."""


@dataclass(frozen=True)
class Custodian:
    """One declared share custodian. All fields are self-reported policy."""

    domain: str
    host: str
    lineage: str
    share_index: int

    def __post_init__(self) -> None:
        _require_text(self.domain, "domain")
        _require_text(self.host, "host")
        _require_text(self.lineage, "lineage")
        if isinstance(self.share_index, bool) or not isinstance(self.share_index, int):
            raise TopologyError("share_index must be an integer")
        if self.share_index < 1:
            raise TopologyError("share_index must be positive")


def _require_text(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TopologyError(f"{name} must be a non-empty string")
    cleaned = value.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise TopologyError(f"{name} contains control characters")
    return cleaned


def canonical_domain(domain: object) -> str:
    """Canonicalise a custody domain label."""
    return _require_text(domain, "domain").lower().rstrip(".")


def canonical_host(host: object) -> str:
    """Canonicalise a declared host name.

    Case, surrounding whitespace and a trailing DNS dot are folded. Loopback
    aliases are folded to one label; no DNS or network lookup is performed,
    so distinct aliases that resolve to the same machine are still a declared
    topology risk the operator must remove.
    """
    cleaned = _require_text(host, "host").lower().rstrip(".")
    if cleaned == "localhost":
        return "loopback"
    literal = cleaned[1:-1] if cleaned.startswith("[") and cleaned.endswith("]") else cleaned
    try:
        address = ipaddress.ip_address(literal)
    except ValueError:
        return cleaned
    if address.is_loopback:
        return "loopback"
    return str(address)


def _validate_custodians(custodians: Iterable[Custodian]) -> list[Custodian]:
    if not isinstance(custodians, (list, tuple)):
        raise TopologyError("custodians must be a list or tuple")
    out: list[Custodian] = []
    seen_indices: set[int] = set()
    for item in custodians:
        if not isinstance(item, Custodian):
            raise TopologyError("each custodian must be a Custodian")
        if isinstance(item.share_index, bool) or not isinstance(item.share_index, int):
            raise TopologyError("share_index must be an integer")
        if item.share_index < 1:
            raise TopologyError("share_index must be positive")
        if item.share_index in seen_indices:
            raise TopologyError("duplicate share_index in custodian declaration")
        seen_indices.add(item.share_index)
        out.append(Custodian(
            domain=canonical_domain(item.domain),
            host=canonical_host(item.host),
            lineage=_require_text(item.lineage, "lineage"),
            share_index=item.share_index,
        ))
    if not out:
        raise TopologyError("custodian declaration is empty")
    return out


def _components(custodians: list[Custodian]) -> list[list[Custodian]]:
    """Group custodians that share a declared host or a custody domain.

    A compromise of one host reaches all shares on that host; a compromise of
    one custody domain reaches all shares administered in that domain. The
    union of those relations is the declared failure-domain partition.
    """
    parent = list(range(len(custodians)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for i in range(len(custodians)):
        for j in range(i + 1, len(custodians)):
            if (custodians[i].domain == custodians[j].domain
                    or custodians[i].host == custodians[j].host):
                union(i, j)
    groups: dict[int, list[Custodian]] = {}
    for i, custodian in enumerate(custodians):
        groups.setdefault(find(i), []).append(custodian)
    return list(groups.values())


def effective_threshold(custodians: Iterable[Custodian], k: int) -> int:
    """Return the fewest declared failure domains that can supply k shares.

    For example, all shares on one host return 1. A threshold that is only met
    by combining shares from domains that share a host or custody domain is
    refused by :func:`assert_separation`.
    """
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        raise TopologyError("k must be a positive integer")
    items = _validate_custodians(custodians)
    if len(items) < k:
        raise TopologyError("custodian declaration has fewer than k shares")
    sizes = sorted((len(group) for group in _components(items)), reverse=True)
    covered = 0
    for count, size in enumerate(sizes, 1):
        covered += size
        if covered >= k:
            return count
    raise TopologyError("fewer than k shares available")  # pragma: no cover


def assert_separation(
    custodians: Iterable[Custodian],
    min_domains: int,
    *,
    k: int | None = None,
) -> list[Custodian]:
    """Refuse a declaration that does not meet the separation policy.

    ``min_domains`` is the minimum number of declared failure domains that must
    be present. When ``k`` is supplied, the effective threshold must also be at
    least ``k``, which is stronger than a raw distinct-domain count.
    """
    if isinstance(min_domains, bool) or not isinstance(min_domains, int) or min_domains < 1:
        raise TopologyError("min_domains must be a positive integer")
    items = _validate_custodians(custodians)
    domains = {item.domain for item in items}
    if len(domains) < min_domains:
        raise TopologyError(
            f"declared custody domains {len(domains)} below required {min_domains}"
        )
    if k is not None:
        if isinstance(k, bool) or not isinstance(k, int) or k < 1:
            raise TopologyError("k must be a positive integer")
        if len(items) < k:
            raise TopologyError("custodian declaration has fewer than k shares")
        if effective_threshold(items, k) < k:
            raise TopologyError(
                "declared co-location collapses effective threshold below k"
            )
    return items


def describe(custodians: Iterable[Custodian]) -> list[dict]:
    """Return a policy report that labels every field as self-reported."""
    items = _validate_custodians(custodians)
    return [
        {
            "domain": item.domain,
            "host": item.host,
            "lineage": item.lineage,
            "share_index": item.share_index,
            "self_reported": True,
        }
        for item in items
    ]
