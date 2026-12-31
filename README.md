# Attestation specification

**Draft, not for production.**

The [c8s attestation protocol](PROTOCOL.md) defines how a client verifies a live
router session and evaluates the cluster behind it. This repository provides
[JSON Schemas](schemas/) and [offline test vectors](test-vectors/) for verifier
implementers.

## Five verification checks

| Check | What it covers |
|---|---|
| `tee` | Hardware evidence for the router and trust authority, and the router’s binding to the session. |
| `boot` | Launch measurements for the boot images. |
| `cluster` | Root filesystem hashes and cluster software components. |
| `policy` | Permitted workloads and the allowlist history required by the caller. |
| `operator` | Who endorsed the cluster’s policy chain. |

The `tee` check is mandatory. A valid hardware quote alone does not establish
which software is running. For `boot`, `cluster` and `policy`, clients can
check their own pins or delegate to a verified operator.

## Implement a verifier

1. Validate the [verification policy](schemas/verify-policy.schema.json) before
   network I/O. [Section 6](PROTOCOL.md#6-verification-policy-and-report)
   defines the prerequisites for each check.
2. Request evidence from `/.well-known/c8s/attest`. Verify the
   [response](schemas/attest.schema.json) using the [wire conventions](PROTOCOL.md#wire-conventions)
   and [live attestation checks](PROTOCOL.md#5-live-attestation) before fetching
   other artifacts. Verify the [active routing rules](PROTOCOL.md#session-and-ta-bindings)
   against the signed public chain even when `checks.policy.mode` is `omit`.
3. Evaluate the requested checks and record each result and the overall verdict
   in the [verification report](schemas/verify-report.schema.json).

## Test offline

Compare your implementation’s output with `expected` in each case. The vectors
test individual checks, not end-to-end verification. See [Conformance vectors](PROTOCOL.md#conformance-vectors)
for case formats, trust roots and the suite digest.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See
[THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) for third-party sources and terms.
