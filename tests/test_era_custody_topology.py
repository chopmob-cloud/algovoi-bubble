# SPDX-License-Identifier: Apache-2.0
"""Tests for declared-topology policy on threshold custody."""

from __future__ import annotations

import unittest

from era_custody_topology import (
    Custodian, TopologyError, assert_separation, canonical_host,
    describe, effective_threshold,
)


class TopologyTests(unittest.TestCase):
    def _custodians(self, count=3):
        return [
            Custodian(f"domain-{i}", f"host-{i}.example", "lineage-1", i)
            for i in range(1, count + 1)
        ]

    def test_all_shares_on_one_host_effective_threshold_is_one(self):
        items = [
            Custodian("d1", "same.example", "lin", 1),
            Custodian("d2", "same.example", "lin", 2),
            Custodian("d3", "same.example", "lin", 3),
        ]
        self.assertEqual(effective_threshold(items, 2), 1)
        self.assertEqual(effective_threshold(items, 3), 1)

    def test_same_domain_across_hosts_counts_as_one_failure_domain(self):
        items = [
            Custodian("d1", "host-a.example", "lin", 1),
            Custodian("d1", "host-b.example", "lin", 2),
            Custodian("d2", "host-c.example", "lin", 3),
        ]
        self.assertEqual(effective_threshold(items, 2), 1)
        with self.assertRaises(TopologyError):
            assert_separation(items, 2, k=2)

    def test_distinct_topology_passes(self):
        items = self._custodians()
        checked = assert_separation(items, 2, k=2)
        self.assertEqual(len(checked), 3)
        self.assertEqual(effective_threshold(items, 2), 2)
        report = describe(items)
        self.assertTrue(all(row["self_reported"] for row in report))

    def test_loopback_aliases_fold_and_ipv6_is_compressed(self):
        self.assertEqual(canonical_host(" DB1.Example.COM. "), "db1.example.com")
        self.assertEqual(canonical_host("localhost"), "loopback")
        self.assertEqual(canonical_host("127.0.0.1"), "loopback")
        self.assertEqual(canonical_host("127.0.0.2"), "loopback")
        self.assertEqual(canonical_host("127.255.255.254"), "loopback")
        self.assertEqual(canonical_host("::1"), "loopback")
        self.assertEqual(canonical_host("[::1]"), "loopback")
        self.assertEqual(canonical_host("0:0:0:0:0:0:0:1"), "loopback")
        self.assertEqual(canonical_host("2001:0db8::1"), "2001:db8::1")
        items = [
            Custodian("d1", "127.0.0.1", "lin", 1),
            Custodian("d2", "127.0.0.2", "lin", 2),
        ]
        self.assertEqual(effective_threshold(items, 2), 1)
        with self.assertRaises(TopologyError):
            assert_separation(items, 2, k=2)
        items6 = [
            Custodian("d1", "::1", "lin", 1),
            Custodian("d2", "[::1]", "lin", 2),
        ]
        with self.assertRaises(TopologyError):
            assert_separation(items6, 2, k=2)

    def test_fewer_domains_or_shares_refused(self):
        items = self._custodians(2)
        with self.assertRaises(TopologyError):
            assert_separation(items, 3, k=2)
        with self.assertRaises(TopologyError):
            effective_threshold(items, 3)
        with self.assertRaises(TopologyError):
            assert_separation([], 1)
        with self.assertRaises(TopologyError):
            assert_separation(items, 1, k=0)

    def test_malformed_declarations_refused(self):
        with self.assertRaises(TopologyError):
            Custodian("", "h", "l", 1)
        with self.assertRaises(TopologyError):
            Custodian("d", "h", "l", 0)
        with self.assertRaises(TopologyError):
            Custodian("d", "h", "l", True)
        with self.assertRaises(TopologyError):
            assert_separation([
                Custodian("d", "h1", "l", 1),
                Custodian("d", "h2", "l", 1),
            ], 1)
        with self.assertRaises(TopologyError):
            assert_separation(["not-a-custodian"], 1)


if __name__ == "__main__":
    unittest.main()
