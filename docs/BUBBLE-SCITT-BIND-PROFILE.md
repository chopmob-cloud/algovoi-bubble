# BUBBLE-SCITT-BIND-PROFILE

Status: profile v0. Normative for any adapter that claims Bubble anchoring of a keystone
binding. Schema: `src/scitt_binding.py`, statement kind `bind`.

## Why this exists

The keystone chain binds a commerce decision to an execution. A durable write (an archive
notarization, an audit report, a database put) adds a third link: the storage binding. Bubble
already carries the epoch and habitat an authority was valid under. What was missing was a
single standard saying how those facts leave the process and become attestable.

The answer is not a new format. RFC 9943 (SCITT architecture) plus RFC 9942 (COSE receipts)
already define it: an issuer signs a statement, a Transparency Service registers it on an
append-only ledger, and a receipt proves inclusion. Bubble's SCITT binding implements the
Merkle machinery (RFC 9162), the COSE_Sign1 structure (RFC 9052) and receipt verification
offline. This profile fixes the statement contents for a keystone binding, so every adapter
produces the same object.

## The minimum standard

A conforming adapter MUST, for every durable write it binds:

1. build a statement of kind `bind`, whose `typ` is `urn:bubble:stmt:bind`;
2. carry the required fields below, all of them, in one statement;
3. have it signed by the suite key named in `suite_id`;
4. record the Transparency Service receipt beside the local binding, when the service accepts
   it;
5. leave the write's own verdict unchanged if the service is unavailable.

### Required fields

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

`era` and `habitat` come from the authority context. An adapter never invents them: if no
authority context was supplied, the statement carries the binding without them.

### Digest form

`decision_ref`, `execution_ref`, `binding_ref` and `habitat` are bare 64 character lowercase
SHA-256 hex strings. The keystone refs are published as `sha256:<hex>`, so the `sha256:` prefix
is stripped before the statement is built. The schema rejects a prefixed value rather than
silently normalising it, because a lenient schema drifts.

## What a receipt proves, and what it does not

A receipt proves the statement was registered at a position in a log the operator trusts. It
does not prove the statement is true. Verifiers MUST recompute every root from the proof and
treat carried identifiers as untrusted (RFC 9942 section 4.4); `verify_receipt` enforces this
and accepts both the RFC 9942 header 394 shape and the MMR profile shape.

The statement says nothing about document bytes or key material. It commits to the three refs;
the document is proven separately by the archive's own Falcon signature and hash chain.

## Failure rule

A Transparency Service is an attestation path, not a gate. If registration fails, the write
still stands, and the adapter records the error beside the binding
(`anchor_error`) rather than failing the call. This mirrors the standing Bubble rule that a
transparency outage must never change a verdict.

## How an adapter follows it

The connector supplies the facts; the operator supplies the statement builder and the
transport, so no Bubble dependency enters the connector.

```python
import scitt_binding as sb

def anchor(facts):                      # facts: the validated binding, as the adapter saw it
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

The adapter hands `anchor` exactly the facts it bound: `action_type`, `decision_ref`,
`execution_ref`, `binding_ref`, `outcome`, `scope`, `executed_at_ms`, `doc_hash`, `entry_id`,
`seq`, and, when an authority context is bound, `bubble`, `era` and `habitat`. A statement built
from anything else is not conforming.
