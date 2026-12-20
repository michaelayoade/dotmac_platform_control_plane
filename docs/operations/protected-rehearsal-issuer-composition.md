# Protected rehearsal-issuer composition source

The sibling module `vendor_cp.deployment.protected_rehearsal_issuer` composes
Control and Approvals for the issuer's own operation. Both producers have
published: Control `0.1.0a17` (tag object `2b8458bc…`, peeled `57441894…`,
record Control PR #74) and Approvals `0.1.0a10` (tag object `66beb423…`, peeled
`b59c812c…`, record Starter PR #1276). CP PR #204 (the Gate-0 composition
adoption) pinned a15/a7; this repin moves the application to exactly these
versions, so the isolated lane
below verifies the same bytes the assembly composes. Mounted routes are
unchanged; there is no operator CLI in this slice.

The sequence has two caller-owned transactions. In the first, Control freezes
the plan with purpose `rehearsal_issuer_operation`, explicit operation `deploy`,
descriptor digest and Foundation execution-plan digest. Approvals opens its
real platform request. The subject is the versioned, canonical text
`v1|<plan UUID>|rehearsal_issuer_operation|deploy|<sha256 execution digest>`;
Approvals' `content_hash` separately holds Control's plan digest.
`held_transition` (`vendor_cp.deployment.approval_barrier`) takes Approvals'
`hold_platform_approval` — a FOR SHARE lock on the request row, validated under
the lock against that exact subject and digest — and runs Control `approve_plan`
in the SAME session and transaction, so a concurrent withdrawal either committed
first (the hold refuses `withdrawn`) or waits for the caller's commit, which
releases both together. No rollout or dispatch call is made. The caller commits
that transaction before issuance.

In a later transaction, the existing three-field
`RehearsalIssuerInvocation` reaches Control's real
`issue_rehearsal_issuer_authorization_for_plan` under the same barrier: the
hold's request id, subject and digest are derived only from Control's frozen
plan (never the invocation), and the plan is re-read after issuance, before the
caller's commit, and must still carry the held decision and digest. The harness evidence is
opaque to this assembly; Control verifies it, checks plan standing and derives
the signed issuer terms. The caller commits Control's issuer ledger write.
Neither the subject nor the command accepts caller-supplied signed A6.4 terms.

Approvals emits its durable `approval.withdrawn` platform outbox row with the
withdrawal UUID as the row ID. The existing kernel relay claims that row and
passes the `ClaimedPlatformEvent` to the composed transport. Its issuer
consumer checks that the row ID equals the payload withdrawal ID and checks
the subject, policy, plan digest and request ID against the frozen Control plan
and its recorded decision reference. It then calls Control
`revoke_plan_approval` with a command ID and revocation reference derived from
the claimed row ID. Control's idempotency ledger makes replay one revocation.
The kernel commits the delivery transaction before settling the outbox row;
delivery failure rolls it back and enters the existing retry/dead-letter path.
Other event types continue to the existing contract activation consumer.

The signer custody reference is purpose `deployment_rehearsal_issuer` at
OpenBao path `secret/dotmac/platform-cp/rehearsal-issuer/signing-key`. This
source records the pointer only. Key creation, materialization, startup
installation, runner identity, and operational Gate-0 acceptance belong to
later packets.

The checked-in `protected_issuer_conformance/release-evidence.json` is the
lane's sole successor coordinate source. Each row names the producing GitHub
repository, its publication-record path and immutable record commit, release
version, annotated tag object, peeled source commit, and wheel SHA-256. The
coordinates were filled, in a reviewed commit, from each producer's completed
publication (Control record commit `ad95f4e1…`, Starter record commit
`d26324f4…`), and an architecture test holds their versions equal to the
application pins. The workflow fetches each
producer's pinned record commit and tag, checks the record is on `main`, the
tag is annotated and peels to the same source, and the producing record binds
the same version, source commit and wheel hash. It derives exact pins and wheel
paths from the manifest, downloads Dotmac wheels solely from private Forgejo,
checks their bytes before installation, then tests installed public signatures
in an isolated venv. The kernel wheel stays governed by the existing harness
lock, `rehearsal_issuer_harness/artifacts.json`.

Control records these publication facts in `docs/published-versions.json`, and
Starter records Approvals' in `docs/inventories/module-release-verifications.json`
(`ModuleReleaseVerifications.v1`: `distribution`, `version`, `tag`,
`tag_object`, `peeled_commit`, `status`, `pinnable`, and `sha256` keyed by the
exact wheel filename). The lane refuses unless each row exists at its pinned
record commit on the producer's `main`. PR CI checks the manifest's shape,
that its versions equal the application pins, and that its wheel hashes equal
`poetry.lock`; the producer records and tags are re-verified in the manual
lane. This lane tests the composition boundary; it is not
a protected run or a Gate-0 receipt.

Control a17's `dc_0016_controller_key_nonreuse` permanently covers every target,
lease and ledger state. Historical duplicate fingerprints make migration refuse
without rewriting history. This source adoption is forward-only: a16 remains
immutable publication history, not a post-cutover fallback. Real OIDC, custody,
issuer readiness and the D16 transition remain separate operational gates.
