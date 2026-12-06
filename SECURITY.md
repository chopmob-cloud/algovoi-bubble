# Security policy

## Scope

This repository publishes the Bubble PQC sandbox reference framework: the
reference implementation, its test suite, conformance vectors, NIST CAVP KAT
fixtures, mutation harnesses and evidence logs. It is a sandbox reference
model. There is no live deployment, no production host and no destructive
capability granted by anything in this tree, so reports are judged against the
code and the claims the documentation makes, not against a running service.

In scope:

- a path where the implementation fails open rather than closed, including any
  gate, verifier or conformance check that passes when it should refuse
- incorrect primitive handling: key or nonce reuse, malleable comparisons,
  missing input validation, non-constant-time secret comparison on a path the
  documentation claims is safe
- erasure or destruction claims that can be defeated (an era reported destroyed
  while recoverable material remains)
- evidence that does not reproduce: a published figure, KAT result or harness
  verdict that a reader cannot re-derive from the committed tree
- secrets committed to the repository or its history

Out of scope:

- the security of the underlying standards or their hardness assumptions
- claims of FIPS 140-3 or CAVP certification, hardware roots of trust, formal
  verification or side-channel resistance: this project makes none of them
- the operational security of any host that runs a copy of this code
- social engineering, denial of service against third-party hosts, and reports
  produced solely by an automated scanner without a demonstrated impact

## Reporting

Use GitHub private vulnerability reporting on this repository
(Security tab, "Report a vulnerability"). That opens a private advisory that
only the maintainers can see. Please do not open a public issue for a
vulnerability.

Include the affected file and version (commit SHA), a description of the defect,
and the smallest reproduction you can give: a command, a test or a script. If
you have a suggested fix, send it in the advisory rather than as a pull
request.

## What happens next

Acknowledgement within 5 working days, and an assessment with a fix plan or a
reason for closing as out of scope. Fixes land on `main` with the gate the
project documents (test suite, KAT, conformance, mutation harnesses) and are
attributed in the advisory and the changelog unless you ask otherwise. There is
no paid bounty. Disclosure follows the advisory: we publish the fix and the
advisory together once a fix is available, and we will credit you by name or
handle unless you prefer otherwise.

## Supported versions

Only the current `main` is supported. This project does not maintain release
branches for the sandbox.
