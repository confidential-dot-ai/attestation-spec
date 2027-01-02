# c8s attestation protocol

**Draft, not for production.** The vectors test individual checks, not end-to-end verification.

Clients verify live router sessions and cluster policy. The router runs on a worker. The trust authority (TA)
issues mesh certificates and maintains two signed logs. Both run in trusted execution environments (TEEs):
bare-metal Intel TDX or AMD SEV-SNP. Distrust host, disks, Kubernetes control plane, network and artifact origins.

Validate caller policy before I/O (§6). After requesting evidence, **finish §5 locally before any
further fetch**, including operator, manifest and allowlist lookups. Reject missing or invalid
required evidence. Never use a failed session. A valid quote alone cannot establish which software runs.

## Wire conventions

The [schemas](schemas/) specify structure (JSON Schema 2020-12, sibling references resolved
locally). Set finite local limits on encoded bytes, expanded bytes and nesting before
processing any input, including HA entries, `/infra`, manifests, operator documents and
Sigstore bundles. Enforce limits while reading, decompressing and decoding, before allocating
or parsing unbounded data. Always enforce protocol caps. Reject YAML aliases and cycles,
duplicate keys and unknown fields. Check decoded values, formats, relationships and signatures
separately. Parse only the bounded envelope before verifying the signed payload's raw bytes.

- Use RFC 8785 canonical JSON (JCS), UTF-8 without BOM or trailing newline. For canonical
  inputs require `raw == JCS(parse_strict(raw))`; never repair bytes before verification.
- `b64` is standard RFC 4648 base64 with required padding for binary blobs, including
  evidence, collateral bodies, anchors and signed envelopes. `b64url` is unpadded base64url
  for handshake tokens, serving leaf hash and router signatures. Reject noncanonical encodings.
- `H` = SHA-256, `S` = SHA-384, both returning bytes. Hex is lowercase (64 or 96 characters);
  tagged SHA-256 is `sha256:` followed by 64 hex characters. `||` concatenates bytes; `Z(n)`
  is n zero bytes. Encode text as UTF-8; `\x00` denotes a single NUL byte.
- `LP(x) = u32be(byte_length(x)) || x`. Frame digests, nonces, keys, ciphertexts and
  session IDs as decoded bytes. Integers use unsigned big-endian widths as marked unless
  explicitly little-endian. Reject overflow; JSON `uint` is restricted to 0..2^53−1 even
  when encoded into 64 bits. `eval_time` and `issued_at` are Unix seconds; date strings use RFC 3339
  with at most 9 fraction digits.
- Operator and member keys are ECDSA P-256 (`ES256`), PEM-encoded PKIX SubjectPublicKeyInfo (SPKI).
  Both use ASN.1 DER ECDSA-SHA256 signatures in `b64`. Router mesh keys are P-256 or
  P-384; router proofs use ASN.1 DER ECDSA-SHA384 in `b64url`.

## 1. Runtime measurements

Replay `confos-rtlog/v1` in order against TDX `RTMR[3]` or SNP `KMR[0]`. Reject NUL in
`kind` or `value`. Hash the event text, **including** any `sha256:` prefix:

```text
R0     = Z(48)
digest = S("confos-rtlog/v1\x00" || kind || "\x00" || value)
Rnext  = S(R || digest)
```

Validate the entire [role profile](schemas/rtlog.schema.json) before replay. All values are tagged SHA-256.

| Index | Kind | TA | Worker | Value |
|---|---|---:|---:|---|
| 0 | `rootfs` | 1 | 1 | dm-verity root hash |
| 1 | `trust-anchor` | 1 | 1 | H(exact staged `trust-anchor.json` bytes) |
| 2–257 | `allowlist` | 0 | 0–256 | H(JCS of `c8s.allowlist/v2`) |

The initrd extends the first two events before `switch_root`. Worker admission (`nri-image-policy`) extends on
every change from the last digest, including returns to an earlier value. Refuse the 257th
allowlist transition and require node recycling. Write `/run/confai-rtlog/rtlog.json`
(root-owned 0644, directory 0755, read-only to the router attester) immediately before extending.
Accept a full match or discard **one final unextended `allowlist`** if the prefix matches.
Use only the matched events for all subsequent checks.

### SNP commitment (`snp-kmr-v1`)

Enable `snp_measurement_registers=on`. Decode `evidence.event_log` as packed 49-byte records
`u8(index) || digest[48]`. Let `D` be the signed 64-byte report data and `T` the corresponding
48-byte transcript (§2 for worker admission, §3 for founding and handoff, §5 for live attestation).
Slices exclude their end. Require:

```text
count = u32le_decode(D[0:4])
D[4:16] == Z(12)
caller_data = T || Z(16)
D[16:64] == S("snp-kmr-v1" || D[0:16] || KMR[0] || ... || KMR[15] || caller_data)
```

Initialize all 16 registers to `Z(48)`. Replay the first `count` complete records, updating
`KMR[index] = S(KMR[index] || digest)`; reject missing records or invalid indices.
Require `count` equal to the matched event count, `KMR[0]` equal to the replay result and
all other registers zero. Check this commitment for freshness even when `boot` is omitted.

## 2. Launch and bootstrap

Keep the launch tuple independent of root disk contents and size. Match the complete
[boot tuple](schemas/common.schema.json) for the verified platform: `tdx` uses `mrtd`,
`rtmr1` and `rtmr2` together (`RTMR[0]` unpinned); `snp` uses `measurement`.

- TDX boots `boot.raw` (512 MiB GPT ESP, `BOOTX64.EFI`, `uki.efi`, `roothash=measured`);
  SNP boots `guest-smp<N>.igvm` with OVMF and the same role's unified kernel image.
- Scan all `vd*` including `vda` for serial `confai-rootfs` (`c8s-ta.raw` or `c8s-worker.raw`).
  Open read-only EROFS `confai-root-data` (p1) with dm-verity tree `confai-root-verity` (p2).
  `confai-root-hash` (p3) is exactly 64 lowercase ASCII hex bytes followed by `Z(4032)`.
- `boot-ta` disables modules. `boot-worker` supplies signed NVIDIA modules and GSP firmware;
  bind-mount read-only at `/usr/lib/modules/<kver>/extra` and `/usr/lib/firmware/nvidia`
  in the new root. Provide empty mountpoints there and for `/run/confai` and `/run/confai-rtlog`.

Mount label `opkeydata` as ISO9660 with `ro,nodev,nosuid,noexec,norock`.
Skip top-level directories whose names start with `..` without reading them. Accept only
regular files among all other entries; stage in `/run/confai`, bind-mounted read-only before
`switch_root`.
Power off on disk, mount, file, validation, signature or GPU gate failure.

| File | Required | Maximum |
|---|---|---:|
| `trust-anchor.json` | both roles | 64 KiB |
| `bootstrap.yaml` | both roles | 1 MiB |
| `bootstrap.yaml.sig` | both roles | 4 KiB |
| `bootstrap-token` | optional, worker only | 16 KiB |
| `etcd.yaml` | optional, TA only | 64 KiB |

Guests and clients check the [anchor](schemas/trust-anchor.schema.json) against its measured
raw digest and JCS bytes. `c8s-trust-anchor/v1` fixes cluster, initial keys, role and an optional
operator identity URL. Without a URL, `operator_identity` is absent, never null or empty.
The TA fixes replica slots and an optional KMS TLS SPKI hash. Workers pin pool, public genesis
and immutable front door mode (`none` for non-routers). Disable PCI hotplug. Omitted
`nvidia_gpu_models` allows verified confidential GPUs or none; `[]` forbids all NVIDIA PCI
devices; a nonempty list requires verified confidential GPUs matching those models.

Verify `bootstrap.yaml.sig` under an initial operator key with scope from the measured anchor:

```text
"c8s-bootstrap/v1\x00" || cluster_id || "\x00" || role || "\x00" || raw_bootstrap_bytes
```

Only then parse the private `c8s-bootstrap/v1` YAML, validate [its role](schemas/bootstrap.schema.json) and
require both scope fields to match. Workers use bootstrap to reach the TA, verify the public
chain and TA evidence against their anchor, then request admission.

Before trusting a peer for TA or worker admission, founding or handoff, apply all checks
in §5 “Hardware and attached collateral” to its evidence. Take platform and
trusted computing base (TCB) policy from measured local configuration or an independently
authenticated operator. Reject missing policy. Never take thresholds from the peer's evidence.

Before issuing a mesh certificate, the TA must:

- Issue a fresh random 32-byte challenge (`b64`). Bind it to the authenticated admission channel
  in TA state. Consume it only once, on that channel, before expiry.
- Verify the certificate signing request (CSR) signature as proof of key possession.
- Check the [node binding][node-binding] `T = S(CSR_public_key_SPKI_DER || decoded_challenge)`.
  Require `T || Z(16)` in TDX `REPORT_DATA` or as SNP `caller_data` (§1).
- Match worker measurements and anchor to one active pool. Certify only the verified CSR key.

## 3. Signed TA chains

Maintain contiguous `cds-<cluster>-head` and `cds-<cluster>-head-private` chains. Name every
ConfigMap of a cluster's Kubernetes store `cds-<cluster>-<suffix>`, and use no suffix that ends with
`-` followed by another suffix. For each [envelope](schemas/envelope.schema.json) use
`B = b64decode(body_b64)` **without reserialization**. For `side` equal to `public` or `private`:

```text
entry_hash = H("c8s-" || side || "-chain-entry/v2\x00" || B)
signed_message = "c8s-" || side || "-chain-sign/v2\x00" || B
```

Verify `sig_b64` before parsing `B`. Require JCS, `v: 2`, matching `cluster`, consecutive `seq`
from 0 and `prev` equal to the preceding entry hash (bare hex; initially 64 zeros). `G` is public
entry 0's hash (`ta_genesis`); every private `genesis` must equal `G`. Advance heads by compare-and-swap.
A minority must neither advance heads nor issue live TA evidence (§5 `ta_evidence`).

### Public policy

Verify [public](schemas/public-entry.schema.json) genesis under an initial key from the measured TA
anchor before parsing. Then require the signature to verify under the **first** key in the signed
`payload.operator_keys` array. This key is the genesis signer. Require the array to contain exactly
that anchor's initial set, without duplicates. Compare keys by DER SPKI. When checking workers, require
their measured initial set to agree. Match `ca_pubkey_pem` to the mesh CA public key and `replica_slots`
to the TA anchor (1, 3 or 5).
Genesis establishes `accepted_ta`.
Later entries require a currently active operator signature:

- `operator_keys` replaces the key set **after** verification under the outgoing set. Reject the entry if two
  of its keys decode to the same public key, even if their text or DER differs (`ERR_CHAIN_INVALID`).
- `accepted_ta` replaces accepted TA builds; `nodes` replaces worker pools. Each pins platform,
  boot tuple, root hash, anchor (TA digest or worker bytes), `boot_ref` and `c8s_ref`.
- `allowlist_digest` activates a tagged allowlist hash and identifies its manifest by `manifest_ref`.
- `routes` replaces [c8s.routes/v2](schemas/routes.schema.json). Require `patterns: []` if present. Reject duplicate
  `(host, match, path)` triples. Backends contain only logical workload and integer port 1–65535,
  e.g. `{"workload":"gateway","port":8080}`. Reject addresses, IPs and internal names including `.svc`.
  Restrict front-door DNS SANs to verified router sandboxes.

Use the c8s [path normalization][paths] and [route selection][route-match] rules. Normalize the raw
request path without its query before either lookup. On failure select no route. On every host exclude
[reserved paths][reserved] and descendants first, including all of `/.well-known/c8s/`. Strip the host
port and lowercase ASCII letters. Prefer `exact`, then longest segment `prefix` regardless of order
(`/api` matches `/api/x` but not `/apis`). Forward the normalized path with the original query.

Before committing a public entry, budget each full §5 `attest` response against 1 MiB uncompressed,
including full history, nested base64 and remaining evidence. Each `allowlist` response has a separate
2 MiB limit. Reject over-budget entries. Alert and migrate to fresh genesis in a replacement cluster
(blue/green) before capacity runs out. Never truncate history.

Exclude private IPs, infrastructure CIDRs, internal hostnames, HA and API endpoints, ConfigMap names,
ACME email, proxy peers, roster, private head, confirmations and private records (even counts and timing)
from public artifacts, responses and errors. Check free text, URLs and decoded blobs too.

### Founding and handoff proofs

Bind a fresh hardware quote and proof of member key possession to one operation on one direct
TLS 1.3 connection. A pending founder before genesis or a receiving TA without private state
may produce this proof without quorum or committed heads. It neither supplies live TA evidence
(`ta_evidence`, §5 `T_ta`) nor authorizes release of the CA or private state.

Use the literal ASCII `label` for the operation:

| Operation | Verifier | Prover | `label` |
|---|---|---|---|
| Founding | Operator | Pending founder | `EXPORTER-c8s-ta-founding-v2` |
| Handoff | Sending TA | Receiving TA | `EXPORTER-c8s-ta-handoff-v2` |

Complete a full handshake before the challenge. Reject early data, resumption, intermediate TLS
termination, redirects and reconnection. Each endpoint independently derives the normal exporter
`E = TLS-Exporter(label, empty context, 32)` on that connection (RFC 8446 section 7.5).
Never send `E` or accept it from a peer.

For each request the verifier draws a fresh 32-byte cryptographically random nonce `N` and sends
a unique 32-byte challenge `C` as `b64`. For founding, `C = N`. For handoff, use the verified
snapshot of both committed heads (`public`, `private`), decoding `G` and both hashes to 32 bytes each:

```text
C = H("c8s-ta-handoff-challenge/v2\x00" || LP(N) || LP(G)
      || u64be(public.seq) || LP(public.hash) || u64be(private.seq) || LP(private.hash))
```

For handoff the sender keeps `N` secret, retains the snapshot and sends only the opaque digest
as the challenge. The verifier scopes each challenge to the connection, operation, cluster, slot
and expected state. On the first response on that connection, atomically check expiry and
consume the challenge before verifying the proof. Reject expired or spent challenges.

The prover uses its own keys, local `cluster_id`, slot and exporter. Require `0 <= slot < replica_slots`.
Set `M = H(member_public_key_SPKI_DER)`. Only for slot 0 founding, set `A = H(mesh_CA_public_key_SPKI_DER)`.
Otherwise, including slot 0 handoff, `A` is empty bytes (`LP(A) = Z(4)`).

```text
T = S(LP(label) || LP(E) || LP(C) || LP(cluster_id) || u32be(slot) || LP(M) || LP(A))
P = "c8s-ta-member-proof/v2\x00" || T
```

The prover returns the fresh quote and a member signature on `P` (ES256, SHA-256 once over `P`,
ASN.1 DER in `b64`) on the same connection. The verifier independently reconstructs `C`, `T` and
`P` from its connection, trusted expectations and the keys being proved. Verify the member
signature and authenticate the quote before parsing claims. Apply all §2 hardware checks.
Require `T || Z(16)` in TDX `REPORT_DATA` or SNP `caller_data` (§1 signed commitment and replay).

Neither the worker CSR binding nor `T_ta` suffices. On any failure, expiry, connection loss or
stale state, withhold all state. Every retry requires a fresh challenge and proof.

### Founding the TA

Use one `c8s ta ha genesis` action without extra files, flags, commands or prompts. Keep the roster out of `bootstrap.yaml`.

1. Verify the cluster is uninitialized. For each of `N = replica_slots` pending replicas, verify
   the founding proof above for a fresh instance-bound member key.
   Check the ordered bootstrap endpoints and one complete independently approved `accepted_ta`
   build including measured anchor. Bind slot 0's CA key to that slot's founding proof and take
   both keys from the same instance and session.
2. Automatically sign genesis and exactly N private `member` entries with the genesis signer.
   Require `seq = payload.slot = i` in order from 0 to N−1, distinct `payload.pubkey_pem` keys matching
   pending slots, `genesis = G`, `public_head = {seq: 0, hash: G}` and normal private `prev` links.
   Verify every roster signature under the actual genesis signer before parsing, including on replay.
   Reject incomplete, extra or member-signed assignments.
3. Before dispatch, reserve this exact initial head pair once per cluster and genesis across all writers
   and retries. Use trusted rollback protection independent of the store. Stage only the signed proposal
   at all named founders. Each verifies it and its assignment; slot 0 checks its CA.
4. Require fresh authenticated votes from a majority of distinct named slots including slot 0 for the
   same `G`, private head and bindings from every private entry hash to `(0,G)`. Atomically check the
   reservation and empty state and commit both heads and bindings once. Block ordinary edits and
   service until fresh quorum confirms committed state.

On retry, including after restart, require trusted continuity and the identical reserved head pair:

- **Proven uncommitted:** resume only with fresh pending proofs and votes and the same atomic checks.
- **Committed:** confirm the pair without reactivation.
- **Unknown completion, lost continuity or conflict:** refuse. Pending status, stale keys and store
  contents alone cannot establish continuity.

Recover via surviving quorum, committed reassignment and live handoff. Permanent quorum loss requires
fresh genesis, even for one slot.

### Private replication and authorization

Before certificate issuance, live TA evidence (including cached `GET /ha/ca-evidence`) or handoff of the CA
or private state, require fresh rollback-protected majority confirmation of both committed heads and
bindings. Refuse on missing or failed chain state, fork, lost slot ownership, unaccepted build or a
head below the recovery cut (minimum retained sequence after fork resolution).

Before handoff, the sender verifies both chains and the recipient's fresh handoff proof
(§3 “Founding and handoff proofs”). Match one complete active `accepted_ta` record
(platform, boot tuple, root hash and measured anchor digest).

Make final authorization atomic with release, even for new replicas. Require fresh quorum
confirmation of the same cluster, `G`, both heads and bindings, committed destination key and
slot at the private head and accepted build at the public head. Recompute `C` from the retained
`N` and newly confirmed state. Require an exact match and an unexpired proof challenge.
Release only on the same live TLS connection that carried the challenge and proof.

Each signed [private body](schemas/private-entry.schema.json) includes `public_head`: exactly `seq` (`uint`)
and `hash` (bare hex SHA-256) of the public tip at commit. Match both to the verified chain rooted at `G`.
Require nondecreasing sequences and identical hashes at equal sequences.

- **Append after founding:** require the exact authenticated public tip even if keys did not change.
  Commit atomically against both authenticated heads, serialized with rotations and revocations.
  Reject if either head changed. Quorum must retain each private entry hash's binding to the exact
  public tip `(seq, hash)` at append across restarts.
- **Replay:** require fresh rollback-protected quorum confirmation of both heads and all bindings.
  Accept only that committed prefix. Match each signed `public_head` to its confirmed tip. Fail closed
  on missing bindings: current heads alone, signed references or storage compare-and-swap cannot prove them.

Verify `B` before reading its type or `public_head`. For unknown epochs try only keys from authenticated
history. After the founding prefix require a verified signer active at commit: an operator **after**
the cited public entry or a member **before** this private entry.

Replay `member` entries in order. After founding any active operator or member may replace any
slot `0 <= slot < replica_slots`. Reject a key already assigned elsewhere, regardless of PEM formatting.
At commit `pubkey_pem` becomes that slot's sole active key, immediately revoking the old key's member authority.

Only operators may sign `secret` (path and sealed hash or null; keep sealed bodies private)
and `infra` ([c8s.infra/v1](schemas/infra.schema.json) settings). Bind `cluster_id` and
`ta_genesis` to the chain. Forbid workload environment variables and container specs.

### Live updates

After founding, append via `POST /ha/entries` (public) or `POST /ha/private-entries` (private). Poll public
policy and `GET /infra` at least every 30 seconds. Apply the TA refusal rules to `GET /infra`. Serve the latest
committed signed `infra` over armTLS, or 404 only if committed history contains no `infra`.

On every poll, including after restart, workers authenticate the active TA against their anchor and current
quorum-backed public chain. Require live confirmation of latest commit status, never a cached head or signature
alone. Verify the raw entry with operator keys from that chain before parsing. Check type, cluster, genesis,
exact `public_head` and signer authority there. Later rotation does not invalidate a committed revision.

Use defaults on authenticated 404 only before the first verified revision. Until `/infra` verifies, the TA uses
bootstrap `ha_endpoints` and `node_cidrs`; workers use signed bootstrap `ta_address` and compiled router
defaults (1 MiB requests, 512 tunnel connections per client, empty proxy peers).

Require one distinct HA endpoint per replica slot in each set. Both roles must reject any supplied node
CIDR set overlapping bootstrap pod or service CIDRs. Require strictly increasing revisions for new
routes and infra separately across restarts (infra starts at 1). Workers atomically persist
`applied_revision` and the authenticated infra `entry_hash`. Reject lower revisions and conflicting
hashes at the same revision. An unchanged poll is a no-op. If applied settings were lost, restore
that revision only from a freshly authenticated current entry matching both values. Keep verified
state on failure.

Apply valid updates within 60 seconds without reboot or runtime log changes, including router
configuration, certificate names, ACME and attestation.

### Workload admission

Store canonical [allowlists](schemas/allowlist.schema.json) and verified component bodies
immutably by digest, retaining history. Keep cluster addresses and build commit IDs out of
allowlist rendering; `{"present":true}` tests variable presence without pinning a value.

Check the final OCI argument vector, including image defaults and workload overrides. Omitted
`command`, `args` and `mounts` each mean `deny`:

- `command`: require an empty vector. An explicit `exact` command consumes a matching prefix;
  `any` consumes nothing.
- `args`: require an empty remainder after matching the command.
- `mounts`: require evidence of the final mounts. Allow only verified platform mounts.

Missing `env` denies all variables. Omitted host ports, capabilities, egress, service-account
and node-service grants deny access. `secrets` lists grant names only. A grant name is the exact
`path` of a private-chain `secret` entry: compare bytes, with no pattern, prefix or normalization.
The grant names in an allowlist are public. Sealed bodies, `secret` entries and other private records
are not: a `secret` entry's `path` is public only where an allowlist lists it as a grant name. Reserve
the router role and node services for trusted components. The TA stamps the role `workload`, and no
other role, in the mesh leaf (§5) of every tenant workload (an entry under the allowlist's
`workloads`). Every other role, including `router` and `worker`, is a role of a trusted component,
and the TA stamps it only in a leaf issued for that component, never `workload`. For rolling
upgrades allow multiple component sets, each with required `retire_after`. Reject duplicate
component-set digests before filtering, even with different deadlines. TA and worker admission
reject retired entries at `eval_time >= retire_after`.

## 4. Release provenance

Publish JCS manifests as GitHub Release files. Reference lower layers by HTTPS `url` and
tagged `sha256` of exact bytes. Verify the digest of every resolved reference.

| Manifest | Content to match |
|---|---|
| [confos.boot-manifest/v1](schemas/boot-manifest.schema.json) | `boot-ta` or `boot-worker`, kernel, worker-only driver version, complete TDX tuple and SNP measurement list |
| [c8s.release-manifest/v1](schemas/release-manifest.schema.json) | Per-role `boot_refs` and verity root hashes, plus `component_set` pointing to `c8s-components.json` |
| [c8s.allowlist-manifest/v1](schemas/allowlist-manifest.schema.json) | Product, channel, `c8s_ref`, `allowlist_url` and `allowlist_sha256`; never copy measurements or manifests |

Publish `<file>.sigstore.json` (`application/vnd.dev.sigstore.bundle.v0.3+json`) alongside each
manifest. For signed channels, verify `messageSignature` on exact canonical bytes, the Fulcio
certificate and Rekor inclusion proof against bundled Sigstore Production TUF trust roots.
Require Rekor's signed integration time for that same artifact digest, signature and certificate.
Reject times after `eval_time`. Check Fulcio certificate validity at that authenticated time;
later expiry alone does not invalidate the signature.
Require `BuildSignerURI` equal to `sigstore_workflow` plus `@refs/tags/` plus the exact version,
`SourceRepositoryDigest == source.commit` (40 lowercase hex) and `RunnerEnvironment == "github-hosted"`.
Enforce `url_prefix`, allowed boot names or product and channel as applicable, and `semver_range`.
Validate nonempty ranges before I/O using npm `semver` 7 range grammar in strict mode.
Strip leading `v` from the version for comparison only. Require all comparators in at least
one `||` branch. A prerelease also needs a prerelease comparator with the same major,
minor and patch in that matching branch.

Fetch over HTTPS without ambient credentials. Validate allowed origins and block private, loopback and
link-local destinations on every hop including resolution and redirects (at most five for
release assets). Browser clients bundle signed artifacts or serve them from their own HTTPS origin.
Apply the same verification to cached or bundled bytes.

## 5. Live attestation

Use HTTPS under `/.well-known/c8s/`. Routers send `Cache-Control: no-store` and `Access-Control-Allow-Origin: *`;
allow `OPTIONS` preflight for `POST` with `Content-Type`. Disable redirects on `attest`.

- `GET attest?mode=lb&nonce=<nonce>` uses the serving TLS leaf.
- `POST attest` takes JSON fields `mode: "pq"`, `nonce`, client `xwing_ek` (1216 bytes) and
  boolean `want_router_key`. Use `POST tunnel` for the v2 CBOR record layer.
- `GET allowlist/<64-lower-hex>` serves canonical bytes (maximum 2 MiB) for every digest in
  the union of replayed router events and public history, including before reboot.

Generate a fresh random 32-byte nonce per [request](schemas/attest-request.schema.json). Limit the
[response](schemas/attest.schema.json) to 1 MiB uncompressed. Require `c8s/attest/v2`, matching nonce and mode,
and in PQ mode the same client key. Require `router_key` in PQ if and only if `want_router_key` is true.

Use the first local failure in this order, even when checking in parallel. Fail `tee` (§6) before
further fetches. Never inspect unauthenticated inner payloads to select an error.

1. Validate the envelope and match the request (`ERR_TRANSCRIPT_MISMATCH` for a nonce mismatch).
2. Check router hardware, then TA hardware. For each check quote, collateral validity and revocation,
   time, then TCB. Expired router collateral precedes an invalid TA quote (`ERR_COLLATERAL_EXPIRED`).
   Report TA evidence outside its time window as `ERR_CHAIN_INVALID`.
3. Check log and anchor replay, public chain, transcript bindings, mesh leaf, then membership,
   including the routes time window (`ERR_CHAIN_INVALID` if outside).

### Hardware and attached collateral

Authenticate each quote and certificate chain to vendor roots before trusting claims. Require non-debug
hardware, allowed platform and acceptable TCB. Use only attached collateral (`url`,
`body` in `b64`, optional raw PEM `issuer_chain`, not URL encoded). Carry forward the nearest preceding issuer
chain where needed. Reject duplicate URLs, missing, malformed, misbound or revoked material, over 64 pieces or
over 10 MiB expanded per set. Require `thisUpdate <= eval_time <= nextUpdate` with zero grace.

- TDX: verify one exact `quote` v4 or v5 frame (reject trailing bytes), Intel PCS v4 `tcb_info`,
  `qe_identity`, `pck_crl` and `root_ca_crl`. Check the launch module identity. Grade launch
  (`TEE_TCB_SVN`) and, whenever present, current (`TEE_TCB_SVN2`) separately. For each, combine
  the platform status first with its module status (nonzero module version only), then with the
  quoting enclave (QE) status. Reject missing applicable grades, `Revoked` and `NoMatchingLevel`.
  An `OutOfDate` module or QE makes the result `OutOfDateConfigurationNeeded` if configuration
  is also needed, otherwise `OutOfDate`. `UpToDate` leaves the status unchanged. Require **each**
  combined status in `tdx_tcb_statuses`. Report the combined launch status (§6).
- SNP: verify the 1184-byte `attestation_report` and DER `cert_chain.vcek` (leaf signature, path, validity).
  Require the AMD Root Key (ARK) signature on the AMD KDS CRL for this product and key type.
  Reject a listed **issuer serial** (ASK for VCEK), never the leaf serial. ASVK for VLEK applies
  only to the collateral check; the evidence schema carries only VCEK. Require `HOST_DATA == Z(32)`
  and VMPL, DEBUG and MIGRATE_MA zero. Require a configured Milan, Genoa or Turin floor. Every component
  of `reported_tcb`, `committed_tcb` and `launch_tcb` must meet `snp_min_tcb`, including Turin `fmc`.

### Session and TA bindings

Check logs and anchors (§§1–2). Replay `cluster.public_log.entries` from genesis (§3). Require the
verified tip and `cluster.ta_evidence.head` to match in sequence and hash. Clients derive routes at that
tip. Routers must apply the latest verified routes atomically with that head. Attest only a matching
snapshot of head, mesh CA and **actual serving routes**. Refuse missing, lagging or substituted routes,
even at equal revisions. A same-head TA refresh still requires all other checks.

Bind each PQ session to that snapshot. At every dispatch require the session snapshot to match
both current verified state and actual serving state. Require trusted current time within the
signed routes window (`not_before <= now <= not_before + max_age_seconds`). Make both checks
atomic with dispatch. On missing state or either failure, invalidate the session before routing,
reject its requests and require fresh attestation.

Use the 32 decoded bytes of `head.hash`. `L` and `C` are H of router mesh leaf and TA mesh CA certificate
DER respectively. Require `F = binding.front_door_mode` equal the measured worker setting.

```text
T_lb = S(LP("c8s/attest/v2/lb") || LP(F) || LP(nonce) || LP(serving_leaf_sha256)
         || LP(L) || LP(C) || LP(head.hash))
T_pq = S(LP("c8s/attest/v2/pq") || LP(F) || LP(nonce) || LP(xwing_ek) || LP(xwing_ct)
         || LP(session_id) || LP(L) || LP(C) || LP(head.hash) || extra)
extra = LP("c8s/router-key-commit/v1") || LP(key_id) || LP(router_xwing_ek)
```

For `lb`, pin `serving_leaf_sha256` to H of the client-observed TLS leaf DER. Accept `ta`
(quote pin instead of WebPKI) or `acme` (also require WebPKI). For `pq`, accept `ta`, `acme`
or `webpki`; require 1120-byte `xwing_ct` and 16-byte `session_id`. Session lifetimes are
positive seconds outside the transcript. If `router_key` is absent, `extra` is empty bytes;
otherwise use its UTF-8 `key_id` and 1216-byte `xwing_ek` as `router_xwing_ek`.

For PQ sessions use the c8s [strict v2 record layer][tunnel] ([vectors][tunnel-tests]) with the
X-Wing shared secret, `T_pq` as transcript hash and `session_id`. Follow its key schedule, CBOR
framing, authentication and replay checks. Enforce the router's [session limits][session]: reject
when idle time exceeds `session_idle_ttl_sec` or age exceeds `session_max_age_sec`.

Verify `identity_proof.signature` under `mesh_leaf_pem` on the 48 bytes of `T_lb` or `T_pq`
(ECDSA-SHA384 hashes them again). If `router_key` is present, verify its `proof` with the same key on
`LP("c8s/router-key-proof/v1") || LP(key_id) || LP(router_xwing_ek) || LP(L)`.

```text
T_ta = S("c8s-ta-evidence/v2\x00" || LP(cluster_id) || LP(H(mesh_ca_public_key_SPKI_DER))
         || LP(genesis) || u64be(head.seq) || LP(head.hash) || u64be(issued_at))
```

Require TDX `REPORT_DATA` or SNP `caller_data` equal the corresponding transcript plus `Z(16)`.
Apply the §3 refusal rules. At refresh check the TA clock against collateral validity. Between
refreshes use `CLOCK_MONOTONIC` to advance the TA's time estimate for expiry and issuance.
Keep `issued_at` fixed for each quote. Changing it requires a fresh quote.
Clients require `eval_time - 1800 <= issued_at <= eval_time + 300`.

### Certificate and membership

Require the mesh leaf to chain directly to `mesh_ca_pem`, be valid at `eval_time` and carry:

- `1.3.6.1.4.1.66378.1.4`: sandbox ID, ASN.1 UTF8String.
- `1.3.6.1.4.1.66378.1.5`: matched workload, ASN.1 `SEQUENCE { version INTEGER,
  name IA5String, role IA5String, allowlistDigest OCTET STRING }`; version 2, role `router`, digest 32 bytes.

Require a public `allowlist_digest` (`ERR_CHAIN_INVALID` if absent). Match the leaf digest to its latest
value (`ERR_LEAF_NOT_ROUTER`), then the **last replayed** router allowlist (`ERR_RTLOG_MISMATCH` if missing
or different), even in active-only mode.

Match the TA to one active `accepted_ta` build and the router to one active `nodes` pool. Check whole records:
verified platform and tuple, root hash, anchor bytes or digest, cluster, worker pool and `ta_genesis`. Require
the target hostname in `front_door.hostnames` and `not_before <= eval_time <= not_before + max_age_seconds`.

## 6. Verification policy and report

Supply endpoint and mode separately from [c8s.verify-policy/v1](schemas/verify-policy.schema.json). Require
all five entries in `checks`, nonempty `checks.tee.platforms` and corresponding TCB controls.
Reject invalid policy before I/O, including empty sets or delegation without `checks.operator.mode: set`.

| Check | Key in `checks` | Prerequisites | What it verifies |
|---|---|---|---|
| TEE | `tee` | mandatory | All §5 checks, never delegated |
| Boot | `boot` | `tee` | Role-specific launch measurements |
| Cluster software | `cluster` | `boot` | Role-specific root hashes and component set |
| Workload policy | `policy` | `boot` and `cluster` | Canonical allowlist digests and history |
| Operator | `operator` | `tee` | Operator endorsement and optional chain floor |

On the CLI, `--policy-file <file>` supplies all five checks. Check flags override file settings.
`--policy` sets only `checks.policy`, the workload allowlist check. `--policy-history strict|active`
selects which allowlist history to verify.

Group two sections under **Policy** in the UI:

- **Workloads** (`checks.policy`): which workloads may run and which allowlist history was checked.
- **Routes** (§5): which workload the active rules select for a host and path. Authenticate those
  rules against the public head even when `checks.policy.mode` is `omit`. A workload digest does
  not pin the mapping. Routes have no separate check status.

`operator` takes `omit` or `set`. For `set` require `head.seq >= min_chain_seq` if configured. Reuse the §5
chain verification from genesis. Pass only if the exact head signature verifies under a trusted key that is
in the operator key set in force before that entry and in the set after it. Only the head signature counts:
a trusted key that is merely listed, or that signed only earlier entries, does not pass. A rotation that
removes its signer fails until a trusted key signs a later head. Select exactly one source of trusted keys.
Fail on mismatch (`ERR_POLICY_MISMATCH`) without fallback:

- **`keys` with `id`:** trust the listed operator public keys. Compare keys by decoded DER SPKI. Before I/O
  reject a key that is not a P-256 SPKI with an uncompressed point, or two entries with the same DER. Skip
  identity lookups. Report the local `id`, not a WebPKI identity.
- **`identities`:** require both measured identity URLs in `identities`, even if different. Fail if either
  measured anchor lacks `operator_identity`. Authenticate each distinct
  [c8s.operator-identity/v1](schemas/operator-identity.schema.json) document by WebPKI at
  `https://<domain>/.well-known/c8s-operator.json`. Require one common `id`. Each document must cover every
  current key with a valid ES256 key (`not_before <= eval_time <= not_after`). Trust a key valid in every document.

For `boot`, `cluster` and `policy` choose one mode:

- `set`: pin the SHA-256 of a boot or c8s manifest, optionally with its URL (`https://...#<64-hex>`
  on the CLI for `--boot` and `--cluster` only).
  Inline alternatives are named boot tuples or `ta_rootfs`, `worker_rootfs` and `component_set_sha256` together.
  Each `checks.policy.refs[]` pins the **body** with exactly `{"sha256":"sha256:<64-lower-hex>"}`.
  Reject a `url` or any other extra field before I/O.
- `signed_channel`: require §4 provenance and policy match.
- `operator`: rely on the proven operator's signed policy; status `delegated`.
- `omit`: skip this check; status `unverified`.

Apply requested `boot` and `cluster` checks to **every historical TA build**, including genesis, and
**all active worker pools**. For each record, match its boot tuple and root hash to its
own role and releases. When `boot` and `cluster` are pinned, require the record's `boot_ref` to
equal `boot_refs[role]` in the manifest named by that record's `c8s_ref`, including URL
and digest. Admission of another build of the same role cannot satisfy this check.
For inline pins, check the named boot tuple against that record and the root hashes and
component digest against its own release, without mixing pins.

Fetch each required allowlist body from the router. Require canonical bytes and match
their tagged SHA-256 to the required digest.

For `checks.policy.mode: signed_channel`, require a public `allowlist_digest` entry for each required
digest. Verify the signed manifest at each required activation's `manifest_ref` (§4).
Require the manifest's `allowlist_sha256`, that entry's `sha256` and the computed body
digest to agree.

When `policy` and `cluster` are pinned, match each allowlist manifest's `c8s_ref` to an admitted
release. For every required body, match each non-retired component set to an admitted c8s
`component_set.sha256`. Require at least one such set in the active body at `eval_time`.
Only historical bodies may have all sets retired.

Default `history: strict` requires admitted digests and available verified bodies across the
full §5 union. Missing either fails (`ERR_POLICY_MISMATCH`). `active` requires both for the active digest only. List
all distinct unadmitted digests in `unpinned_history`, sorted ascending. Strict success
has an empty list.

After §5 succeeds, evaluate `operator`, `boot`, `cluster`, then `policy`. Record the first
failure on its own check and continue independent checks. A requested check with an omitted,
failed or `ungrounded` prerequisite is `ungrounded` (`ERR_UNGROUNDED`). Direct delegation
requires `operator`, so failed operator verification leaves explicitly delegated boot
ungrounded. Omission does not relax §5.

For each grounded `boot`, `cluster` or `policy` check, proceed in order:

1. Authenticate all required manifests. Use `ERR_MANIFEST_SIGSTORE_INVALID` for §4 Sigstore failures.
2. Check direct policy requirements (`ERR_POLICY_MISMATCH`).
3. Check release references (`ERR_CROSS_LAYER_MISMATCH` on the referencing check).
   `cluster` owns the `boot_refs` comparison. `policy` owns `c8s_ref` and component-set comparisons.

Successful checks are `proven` unless delegated directly or through any prerequisite.
Only successful active history emits `ACTIVE_ONLY_HISTORY`, even with an empty list.
Use `active_only` instead of `proven`; delegation retains `delegated` and the warning.

Emit [c8s.verify-report/v1](schemas/verify-report.schema.json) as JCS with all five `checks` and their
`warning_codes` arrays. Omit absent fields; never emit nulls or prose. On a §5 failure mark
`tee` failed and other rows `unverified`; omit TCB data and the top-level `cluster` identity.
Otherwise include that identity and both TCBs (SNP: platform only), even if `checks.cluster` is
`unverified`. Add `SNP_KMR_UNGROUNDED` to `tee` if either platform is SNP and boot is omitted.
For proven `operator` report the selected `id` and authenticated `chain_seq`.

The top-level `cluster` identity carries `head_signer_pubkey_pem`, the key whose signature on the head verified.
Copy its exact chain text: the first element, in array order, of the key set in force before the head whose DER
equals the signer's. That set is genesis `payload.operator_keys` or the latest `operator_keys` entry's
`payload.keys`. A client without a pin may save the key in `checks.operator.keys` from a report whose verdict
is not `failed`, and replaces a saved key only on its user's decision. That first use is unauthenticated: it
binds later sessions to whoever holds that key, not to a known operator.

Include `matched` only for authenticated release metadata. Deduplicate by manifest digest;
sort `checks.boot` matches by `(role, sha256)` and `checks.cluster` matches by `sha256` ascending.
Report only the active allowlist match. Preserve chain and event order; never sort measured history itself.

`failed` or `ungrounded` rows contain status, schema `error_code` and empty warnings. Either
forces verdict `failed`. Otherwise any warning gives `verified_with_warnings`; else `verified`.

## Conformance vectors

Each [vector file](test-vectors/) is JCS `{"cases":[…]}` with `name`, `input` and `expected`. Fixture projections
are not wire fields. Synthetic signers and claims do not establish authenticity.

Run every case offline. Source references record provenance only. Pin trusted roots independently
of the fixtures. Verify reports, quotes and VCEKs against current collateral at the case's
`eval_time` (zero grace) before comparing claims. Neither authenticity nor a passing TCB check establishes §5.

| Files (`.json`) | Interpretation |
|---|---|
| `*-schemas` | `schema` names the local schema; boolean means structural acceptance only. |
| `canonical`, `bootstrap`, `chain` | Strict parse and JCS bytes; exact YAML framing with injected signature result; raw entry hash and signature preimages only, not valid history. |
| `authorization` | `verified_by` names the sole accepted synthetic signer (null: none). Hashes are labels. Trace `verify:N` before `parse:N` for genesis and transitions. |
| `private-authorization` | Isolated post-founding checks. Synthetic signers and hashes as above. Each public entry gives the resulting operator set. Compare `accepted` (for infra: apply this revision) and the exact trace. `commit` authenticates the quorum binding of entry hash to public tip on replay; `current` authenticates the live TA's latest infra hash (`current_infra`). Then `verify` before `parse`. Check the signed `public_head` and monotonicity after parsing. Append ends with `cas` if validation succeeds. Production may reject earlier on authenticated evidence but must still verify before parsing. |
| `founding` | `verified_by` models signatures on projected genesis and JCS private entries. Match `genesis.body.payload.operator_keys` to measured `operator_keys` as a set, with `genesis.verified_by` first in signed order. Compare each `pending[i].endpoint` with `endpoints[i]`; `channel_bound` models channel-bound attestation. Check slots, links, reservation and fresh votes. Compare `trace` (`verify:genesis` before `parse:genesis`, then `verify:i` before `parse:i` per entry), `accepted`, `activated` (first commit only) and `release` (also requires `current_quorum`). |
| `founding` retries | `continuity: reserved_before_dispatch` means trusted reservation with `committed: null`; resume only the same proposal. `committed` includes restart with trusted committed state. `continuity_lost` forbids resumption. |
| `ta-bindings` | Use synthetic exporter, nonce and SPKI hashes. Enforce §3 byte widths. Require `ca_spki_sha256` exactly for slot 0 founding and `genesis`, `public_head`, `private_head` exactly for handoff. Compare label, challenge, transcript, TDX `REPORT_DATA` or SNP `caller_data`, `H(P)` and all preimages (`preimage_b64` is the input to `S`). Copy the input named by `reference`. Set the top-level field in `change`, adding it if absent or replacing its entire value. Reject invalid inputs or a mismatch with the original proof. |
| `ta-proof-checks` | `proof`, `evidence` and `possession` name positive `ta-bindings` cases. Return true exactly when the authenticated hardware data from `evidence` and signed message from `possession` both match the bytes recomputed for `proof`. |
| `ta-proof-checks` with `attempts` | Start with one fresh challenge on `A` for `proof` (`handoff-slot-0`). Replay the same response in order. Compare one release boolean per attempt. The first response on `A` spends the sole challenge even on failure. Require it unspent on arrival, `proof_connection` and `release_connection` both `A`, and release-time `state` equal to the proof's `cluster_id`, `slot`, `member_spki_sha256`, `genesis`, `public_head` and `private_head`. Recompute `C` from the retained nonce and release-time genesis and heads; require the original bytes. Require `fresh`, `evidence_valid`, `possession_valid`, `quorum`, `bindings_current` and `build_accepted` all true. |
| `member-slots` | Isolate ordinary assignment rules, not a founding history. Start with `replica_slots` vacancies and fixed `operator_keys`. Apply `assignments` in order using synthetic signers. Compare `accepted` and final `slots` (null if vacant). Stop before applying the first rejected assignment. |
| `transport` | Mock HTTPS GET hops: 302 to next URL, then 200 with `body_utf8`. Compare request trace, credential absence and digest result without network I/O. |
| `routes` | Match normalized hosts and paths using the case's synthetic `reserved` prefixes instead of the §3 list. Null means no selection. |
| `rtlog`, `kmr` | Expand `repeat_allowlist` by cycling values for `count` events before validation. Compare matched prefix, register steps and packed SNP commitment (`snp-kmr-v1`). |
| `admission` | `worker_hardware` and `container_launch` isolate hardware and omission checks (boolean). Null `observed_mounts` means unavailable. For `tdx_status`, `current_required` indicates `TEE_TCB_SVN2`. Compare combined launch and current grades (null if missing or inapplicable) and acceptance. |
| `launch-files` | Apply the §2 table's required files and maximum sizes for `role` (`ta` or `worker`) to the byte lengths in `files`. Reject other roles and names the table does not list for `role`. Compare `accepted`. |
| `live-state` | `infra_poll` tests persisted revision and hash, settings presence and live confirmation (`unchanged`, `restore`, `apply` or `reject`). `pq_dispatch` checks snapshot equality and signed route validity at dispatch (Unix seconds). |
| `hardware` | `check` selects one claim, freshness or collateral predicate; issuer labels model carry-forward, not a universal sort order. `amd_issuer_revocation` injects path and CRL signature results; check product, key type, issuer and its serial. |
| `vendor-evidence` | Verify AMD (Milan, Genoa, Turin ASK) and Intel issuer certificates and CRLs under the given roots. Compare update times, `current` in `eval_times` order, revoked serials and `issuer_revoked`. ASVK and revoked AMD issuers are synthetic only. This does not verify quotes. |
| `snp-reports` | `vendor_case` names a `vendor-evidence` case supplying the ARK, ASK and CRL. Verify `report`, `vcek` (DER except for the original Turin PEM) and their chip and reported TCB binding. Only `milan_v3` meets `min_tcb` across all three TCBs. Null `cpuid_product` means absent. |
| `snp-reports` Turin v5 | Match the Turin product and check `fmc` in reported, committed and launch TCBs. All three fail the bootloader and SNP floors. Zero `REPORT_DATA` does not bind a caller (`kmr: null`); nonzero `HOST_DATA` also fails §5. |
| `snp-reports` KMR | Where supplied, replay the signed count of `event_log` records with the supplied `caller_data` (§1). All three commitments match but fail c8s padding and auxiliary register checks. `same_measurement_as_full` compares signed launch measurements to `genoa_kmr_full`, not a boot pin. |
| `turin` | Use `vendor_case` as in `snp-reports`. Verify the DER VCEK only, not a report. Compare signed `fmc` against `min_fmc` in order (0 passes, 1 fails). |
| `tdx-quotes` | Consume each `quote` as one exact frame without trimming. Verify it and `attached_collateral` against the Intel root in `vendor-evidence` case `tdx_intel_root_crl`. [Source notes](THIRD_PARTY_NOTICES) identify the padded original. All signatures pass. Compare combined launch and current statuses (null if inapplicable). Only the non-debug v4 meets `tdx_tcb_statuses`; v5 has `NoMatchingLevel`. |
| `sigstore` | Verify the cosign v3.1.7 checksums artifact and v0.3 `messageSignature` bundle against the pinned trusted root, certificate identity and OIDC issuer. Check artifact digest and authenticated Rekor integration time (equal to `eval_time` here). This does not test §4 release-channel policy. |
| `workflow-signature` | Verify the Confidential Inference `v0.28.0` bundle with the trusted root in `sigstore.json` and the supplied OIDC issuer and identity. Check Fulcio validity at authenticated Rekor time; the leaf has expired by `eval_time`. Match the exact workflow tag, source commit and GitHub-hosted runner. This artifact is not a §4 manifest. |
| `transcripts`, `provenance` | `step` selects preimage and digest calculations or one binding, range, post-signature or cross-layer predicate. PQ binding cases compare SHA-256 of client keys and router key presence. |
| `transcripts` routing | `router_snapshot` compares the verified head, CA and complete routes (`verified`) with serving state (`snapshot`). `router_dispatch` also requires both to match the authenticated PQ `session` snapshot. |
| `grounding` | Each mode triple indexes outcomes by `policy` mode and history; `reject_policy` precedes evaluation. Membership cases use consecutive snapshots. |
| `history` | Symbols stand for digests. `updates` tests transitions; `available` and `admitted` distinguish verified retrieval from policy acceptance. |
| `reports` | Project checked facts at fixed `eval_time`. `local_failure` selects the §5 check that fails before further fetches. For operator checks require `chain_verified`, which implies the head signer is in the pre-entry set. `chain_keys` maps key labels to exact chain text, including keys of earlier entries; compare labels by decoded DER. `chain_verified` does not cover duplicate keys: two labels in `pre_head_key_labels` or `active_key_labels` that decode to one public key fail §5 (`ERR_CHAIN_INVALID`), even if their DER differs. Both sets come from later `operator_keys` entries. `head_signer_label` names the first pre-entry element matching the head signature; `cluster.head_signer_pubkey_pem` equals its `chain_keys` text. Test the signer against pre-entry and active keys, then against identity keys or the decoded `keys`. `operator_documents` omits a role (`ta` or `router`) whose anchor lacks `operator_identity`. `reject_policy` cases carry only `eval_time`, `modes` and operator policy fields and expect rejection before I/O. Compare JCS of `expected.report` and its tagged SHA-256. |
| `layer-failures` | Start with the `reports_case` input from `reports`. Project release signature and policy results, worker boot references and active allowlist release references. Other checks pass. Compare JCS of `expected.report` and its tagged SHA-256. These cases do not verify signatures. |

For a suite digest, sort `test-vectors/*.json` by ascending UTF-8 path bytes relative to the
repository root, using `/` separators. Compute SHA-256 over the concatenation of
`LP(path) || LP(exact_file_bytes)` for each file, with no other separators or normalization.

[node-binding]: https://github.com/confidential-dot-ai/confidential-kubernetes/blob/2fab9f197bff1f1339ae4b8a704b875041ddea12/internal/cmds/ta/attest_node.go#L28-L46
[paths]: https://github.com/confidential-dot-ai/confidential-kubernetes/blob/2fab9f197bff1f1339ae4b8a704b875041ddea12/pkg/routes/path.go#L7-L55
[route-match]: https://github.com/confidential-dot-ai/confidential-kubernetes/blob/2fab9f197bff1f1339ae4b8a704b875041ddea12/pkg/routes/match.go#L64-L158
[reserved]: https://github.com/confidential-dot-ai/confidential-kubernetes/blob/2fab9f197bff1f1339ae4b8a704b875041ddea12/charts/lib/templates/_router.tpl#L81-L100
[tunnel]: https://github.com/confidential-dot-ai/confidential-kubernetes/tree/2fab9f197bff1f1339ae4b8a704b875041ddea12/pkg/overenc
[tunnel-tests]: https://github.com/confidential-dot-ai/confidential-kubernetes/blob/2fab9f197bff1f1339ae4b8a704b875041ddea12/pkg/overenc/testdata/tunnel_v2_vectors.json
[session]: https://github.com/confidential-dot-ai/confidential-kubernetes/blob/2fab9f197bff1f1339ae4b8a704b875041ddea12/internal/cmds/taattest/sessions.go#L66-L180
