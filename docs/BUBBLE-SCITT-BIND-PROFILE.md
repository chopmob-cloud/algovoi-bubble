# BUBBLE-SCITT-BIND

Status: descriptive. This note records which payload fields Bubble's `bind` statement carries. It
is not a profile, a wire format or a conformance regime: the statement itself is SCITT as
published, and this file adds nothing to it.

## What a bind statement is

A SCITT statement, exactly like the other Bubble kinds (`destroy`, `verdict`, `disclosure`,
`checkpoint`, `merge`). Same shape (`src/scitt_binding.py`, `make_statement`), same
`urn:bubble:stmt:<kind>` naming, same COSE_Sign1 signing under RFC 9052, same COSE receipt and
RFC 9162 Merkle verification under RFC 9942 section 4.4, same offline verification path. Only the
payload differs.

The architecture is RFC 9943: a single issuer signs a statement, a Transparency Service checks a
registration policy, records it on an append-only log, and issues a receipt proving inclusion. No
new format, no new verification rules, no new trust model.

## Payload fields

| Field | Type | Meaning |
|---|---|---|
| `iss` | text | issuing service, e.g. `keystone-archive` |
| `era` | int within `MAX_ERA` | the Bubble epoch the authority was valid under |
| `ts` | int | statement time, epoch seconds |
| `suite_id` | text | the Bubble suite that sealed the authority |
| `decision_ref` | digest | the keystone decision the write descends from |
| `execution_ref` | digest | the execution binding for this write |
| `binding_ref` | digest | the storage binding for the sealed artefact |
| `action_type` | text | what was done, e.g. `archive:notarize` |
| `outcome` | text | one of `COMMITTED`, `SKIPPED`, `FAILED`, `REVERSED` |
| `habitat` | digest, optional | the habitat the authority was bound to |

`era` and `habitat` come from the authority context the caller bound. Nothing here invents them:
with no authority context, the statement carries the binding without them.

The refs are bare 64 character lowercase SHA-256 hex. The keystone publishes `sha256:<hex>`, so
the prefix is stripped by the caller before the statement is built; the schema rejects a prefixed
value rather than quietly normalising it.

## What a receipt proves

Inclusion, not truth: the statement was registered at a position in a log the operator trusts.
Verifiers recompute every root from the proof and treat carried identifiers as untrusted
(RFC 9942 section 4.4); `verify_receipt` enforces that and accepts both the RFC 9942 header 394
shape and the MMR profile shape.

The statement commits to the three refs. It says nothing about document bytes or key material:
the document is proven separately by the archive's own Falcon-1024 signature and hash chain.

## Failure rule

A Transparency Service is an attestation path, not a gate. If registration fails or times out,
the write still stands and the error is recorded beside the binding (`anchor_error`), because a
transparency outage must never change a verdict.

## Wiring an adapter

The connector supplies the facts; the operator supplies the statement builder and the transport,
so no Bubble dependency enters the connector.

```python
import scitt_binding as sb

def anchor(facts):                      # the validated binding, as the adapter saw it
    stmt = sb.make_statement(
        "bind",
        iss="keystone-archive",
        era=facts["era"],
        ts=facts["executed_at_ms"] // 1000,
        suite_id=suite_id,
        habitat=facts["habitat"],
        decision_ref=facts["decision_ref"].removeprefix("sha256:"),
        execution_ref=facts["execution_ref"].removeprefix("sha256:"),
        binding_ref=facts["binding_ref"].removeprefix("sha256:"),
        action_type=facts["action_type"],
        outcome=facts["outcome"],
    )
    return {"receipt": sb.register(priv, stmt, key_id, transport), "suite_id": suite_id}

client = keystone_archive_client(archive, decision_ref=decision, anchor=anchor)
```

`anchor` receives exactly the facts the adapter bound: `action_type`, `decision_ref`,
`execution_ref`, `binding_ref`, `outcome`, `scope`, `executed_at_ms`, `doc_hash`, `entry_id`,
`seq`, plus `bubble`, `era` and `habitat` when an authority context is bound.
