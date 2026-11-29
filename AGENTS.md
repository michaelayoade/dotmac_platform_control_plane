# AGENTS.md — hard rules (canonical)

The Vendor Control Plane is an **assembly** over the pinned `dotmac-kernel`. It
owns **vendor/product lifecycle** (accounts, provisioning contracts, later
deployment lifecycle). It is **not** a product data plane and never holds a
product's tenants, subscribers, or customer records.

Each rule names the test/contract that enforces it. If a rule here and a test
disagree, fix the drift.

1. **Kernel is a pinned dependency, consumed public-surface-only.** Import only
   the kernel's public API — `SUPPORTED_MODULES` + top-level `__all__`. No copied
   kernel files, no private/internal names, no import-path shims
   (`tests/architecture/test_deny_cases.py::test_d5_*`, **D5**).
2. **One control-plane database; the kernel owns the engine.** No `create_engine`
   / `sessionmaker` in vendor code, no product database DSNs (**D1**).
3. **No product data-plane imports.** Never import `dotmac_sub`/`crm`/`erp`/`app`
   (**D2**). Cross-system collaboration is via APIs/webhooks only, per the
   Dotmac app-independence standard.
4. **Vendor-owned simulation provider only, this phase.** A non-`fake`
   `VENDOR_PROVIDER_MODE` FAILS STARTUP; no real-provider SDKs are imported
   (**D3**). Runtime code implements the side-effect-free laboratory provider
   locally and never imports `dotmac_kernel.testing`; the kernel test kit is
   test-only. No **Vendor-owned** fleet tables and no Vendor
   `DeploymentRunner`: ADR-0011 contracts the cutover that composes the
   independent Deployment Control module's `mod_deploy` desired-state tables,
   while real provider transport remains exclusively behind Dotmac Integrator
   (ADR-0007). The prohibition is on a VENDOR-owned fleet owner; composing the
   independent one is what makes it affordable. `src/vendor_cp/provisioning/`
   and `src/vendor_cp/deployment_profile.py` are neither — a contract
   laboratory that owns no table, and a surface selector.
5. **Platform-actor auth through the kernel, and ONE owner per route.** One
   authority, two kernel-owned transports: the JSON API depends on
   `dotmac_kernel.platform_auth.require_platform_admin` (bearer), and the
   composed `platform_admin` facet authenticates every non-entry browser route
   through its declared `kernel_platform_session` profile, whose provider is
   `require_platform_web_auth` (session cookie). Vendor code re-implements
   neither and DECLARES neither on a browser route: a route answering to two
   authentication owners has no single authority over who may reach it, and the
   console proved it — a valid browser session passed the facet and was then
   refused by a bearer-only handler guard, making `/platform/console`
   unreachable with exactly the credential it accepts. Browser cookies never
   authenticate API routes and API bearer credentials never become browser
   sessions. Every unsafe browser route keeps `require_csrf`. Checked on the
   CONSTRUCTED dependency graph, never on source text — a signature scan cannot
   see a router-attached or nested dependency, which is how the two-owner shape
   survived (**D4**; ADR-0014;
   `tests/architecture/test_browser_authentication_ownership.py`,
   `tests/unit/test_console_browser_authentication.py`).
6. **Vendor logic lives in services; routes/web are thin adapters.** Business
   decisions have one named owner; adapters validate-authorise-delegate.
7. **Atomic, idempotent, audited mutations.** Account/lifecycle commands are
   typed, own their transaction, are idempotent, and write audit — reusing the
   kernel's transaction authority (`get_db`/`conflict_savepoint`) and audit
   write-side.
8. **Branch before committing; merge only on green.** Protected `main`. Pin the
   kernel to an EXACT version (`==`, never a range or caret); bump deliberately
   when a new alpha ships. **`pyproject.toml` is the authority for which
   version that is** — this file deliberately does not repeat the number. A
   second copy of a version literal is a second thing to forget, which is
   exactly how this line came to say `a8` while the pin said `a9`.
9. **Bindings state facts; plane selections state intent.** A
   `PrerequisiteBinding` says where an effect comes from, and this assembly
   binds every kernel effect required by the currently composed modules —
   including `tenant_scope_catalog.v1`, because
   kernel `0001` really does create `public.tenants` here. A
   `ModulePlaneSelection` says what this product installs, and it selects
   `PLATFORM` alone for `approvals` — never as a side effect of a version bump,
   and only behind the cutover contract that authorised it. Never reintroduce
   the a60
   model in which an absent binding selected a plane, and never create a tenants
   table, a sentinel tenant, or a nullable tenant column to satisfy a module
   (`dotmac_starter_mt` ADR-0028; `tests/architecture/test_migration_prerequisite_bindings.py`,
   `tests/migration/test_selected_planes.py`).
10. **Coverage is catalogue-derived; exceptions are named and ratcheted.** Two
    halves, and the distinction between them is the rule. WHICH tables get
    audited is never a literal list: module schemas go through the kernel's
    `audit_live_schemas`, `public` is classified from the live catalogue, and
    the vendor-owned subset is derived by diffing the lineages — so a table
    added tomorrow is covered the moment its migration runs. WHAT an exceptional
    category contains IS named exactly — `TENANT_CATALOGUE`,
    `UNMONITORED_SPLIT_SCOPE` — and every such set is
    ratcheted in both directions, so it cannot grow quietly or shrink without
    the declaration being lowered in the same change. A privilege proof over a
    hand-listed set of TABLES is the regression; a hand-listed set of
    EXCEPTIONS, each justified and dated, is the contract
    (`tests/migration/test_composed_live_catalog.py`,
    `tests/architecture/test_shadow_overlaps.py`).
11. **A deployment profile selects surfaces and nothing else, and production
    accepts only a profile that says so.** Read it once, in `build_spec()`. It
    may not DROP a persistence owner and may not change behaviour; feature
    code never branches on a profile name (`dotmac_starter_mt` ADR-0003, deny case D6).
    Dropping the manifest and withholding its ROUTES are different acts — see
    the fourth paragraph, which is where that distinction became load-bearing.

    ADR-0015 adds the production half. A profile that publishes the
    `provisioning` surface must declare `laboratory=True` and can never be
    `production_accepted`, because that surface's only implementation is a
    side-effect-free simulation — publishing it in production answers an
    operator with a fabricated plan through an authenticated API. A production
    environment refuses such a profile at boot, keyed on
    `VENDOR_PROVIDER_MODE` rather than on the flag, and refuses an ABSENT
    profile rather than inheriting the `full` fallback that publishes every
    withheld surface. The deploy-script grep is the cheap early check, not the
    only one: it never runs on a restart.

    Every profile carries a `version` and an explicit `surface_inventory`
    checked for COMPLETENESS, so a new surface cannot join a production profile
    by simply existing, and a profile whose EFFECTIVE SURFACE SET changes is a
    version bump rather than a silent redefinition of a name already on a host.
    Neutrality is asserted, not argued: a change that reworks the declarations
    without moving a route compares the mounted route set — path, methods and
    route name — across every profile, and bumps the versions if it cannot.

    **Admission covers every route-bearing COMPOSED MODULE, not only the Vendor
    adapters** (ADR-0019, 2026-09-04). `build_spec` used to filter
    `VENDOR_SURFACES` and splice `STATEFUL_MODULES` in RAW, and the completeness
    check compared a declared inventory against a HAND-WRITTEN roster of vendor
    feature names — so a composed module's code could not enter the roster's
    universe and "a module mounts a surface no profile declares" was not a case
    the guard could express. Both hand rosters are now DERIVED from the composed
    manifests: `route_bearing_codes` reads the five manifest route fields (the
    complete set of places this kernel mounts from), `withholdable_surfaces`
    subtracts the one hand-declared `NEVER_WITHHELD_SURFACES`, and
    `admit_surfaces` refuses at boot with a typed `AdmissionRefusal` — asserted
    as a member, never as prose, because this module refuses in four ways.
    Admission runs against the UNPROFILED manifest set, because a profile
    checked against its own output reads every withheld surface as one that
    publishes nothing. The repair is derivation rather than a roster entry
    because the omission is a CLASS: four composed modules declare in their own
    prose that the release shipping their routers is still ahead of them, and
    `dotmac-deployment-control` has shipped a `platform_admin` browser surface
    since `0.1.0a8`.

    **Withholding a route and dropping a manifest are different acts, and a
    STATEFUL module's routes may be withheld.** The old rule — no profile may
    name a persistence owner in its withheld set — was a proxy, and it had to
    go: a module that ships an operator screen must be withholdable or it
    force-publishes into every production profile. What replaces it is the
    property the proxy stood for, asserted directly against an
    a11-SHAPED PLANT: the real `deployment_control` manifest carrying the
    surface a8 shipped, withheld, with every non-route field compared field by
    field and the named subset — `platform_tables`, `migration_prefix`,
    `migration_branch`, `requires`, `audit_actions`, `database_catalog` —
    RATCHETED two-directionally against the pinned kernel's manifest field set,
    because `database_catalog` is a11's declaration and does not exist on
    `ModuleManifest` at the pinned kernel. An assertion that cannot run is
    RECORDED as absent, never skipped. The same plant is proved REAL by mounting
    its route in a built application once a profile inventories it. That plant is the LIVE coverage; the per-profile
    registry+lineage check over `assembly.STATEFUL_MODULES` — derived from that
    tuple rather than listing modules by hand, the earlier version named five
    while the assembly composed six — is the coverage that ARRIVES with the
    first real pin of a route-bearing module. They are not the same coverage
    (`tests/architecture/test_deployment_profile.py`).
12. **An authority cutover is contracted before it is composed, and its premise
    is checked.** ADR-0005 records the Approvals switch: the estate was MEASURED
    (`TARGET_ABSENT`), not assumed, and `v013` re-checks emptiness under
    `ACCESS EXCLUSIVE` in the same transaction that drops the legacy tables,
    failing closed if a row exists. `dotmac-approvals` is the authority;
    `vendor_cp.approvals.adapter` is the ONLY seam and is typed with no `Any`.
    The retired local writer's call sites are ratcheted at ZERO. Commercial
    Agreements follows the same checked-premise shape under ADR-0008 and
    `v015`: `dotmac-commercial-agreements` is the sole agreement lifecycle,
    history, audit and outbox owner; `vendor_cp.contracts.adapter` is the only
    seam; and the retired service/models call sites stay at zero. Licensing
    follows under ADR-0009 and `v016`: `dotmac-licensing` is the sole issuer,
    lifecycle, acknowledgement and revocation owner;
    `vendor_cp.licensing.adapter` is the only seam; Vendor temporarily retains
    product-held signing custody and delivery; and all six retired or
    ownership-ambiguous module paths stay at zero. Do not build
    parity, backfill, synthesized requests or sealed evidence against an empty
    estate — `dotmac_starter_mt` ADR-0031 governs a cutover WITH data, and this was not one. Composed
    and authoritative in code is NOT adopted
    (`tests/architecture/test_approvals_authority.py`,
    `tests/migration/test_authority_switch.py`,
    `tests/architecture/test_commercial_agreements_authority.py`,
    `tests/migration/test_commercial_agreements_authority_switch.py`,
    `tests/architecture/test_licensing_authority.py`,
    `tests/migration/test_licensing_authority_switch.py`).

    **Adoption is per owner and is evidence, not a neighbour's milestone.**
    Approvals and Entitlement Allocation cleared it on 2026-08-17 with
    production deploy `32022599873`; Commercial Agreements and Licensing
    switched after that deploy and are still below adopted. Each owner's
    ADR § "Adoption plan" carries what each owed. Both are discharged: approvals
    is at `0.1.0a5` with the `outbox_relay.v1` binding, allocation at `0.1.0a6`
    needing no new binding. **An effect a composed module declares must be
    bound**, and the requirement is DERIVED from the composed manifests rather
    than listed, because approvals wrote the relay from a1 and declared it only
    at a5 — for three releases this assembly satisfied an effect no test could
    see it needed.
13. **A guard exemption dies with its premise.** The assembly-local waiver for
    the legacy allocation tables shadowing `mod_ealloc` was REMOVED when `v014`
    dropped those tables, not lowered and not left describing nothing: an
    exemption whose premise has evaporated keeps widening a gate for facts nobody
    has examined (`dotmac_starter_mt` ADR-0018 — distinct from this
    repository's ADR-0018, which rule 22 cites). The composed live-catalogue
    audit now consumes the kernel gate raw, with no subtraction at all. When you retire an exemption,
    delete its prose in the same change — `test_stale_claims.py` fails if a
    document still describes a retired exemption as live.
14. **Cross-repository engineering governance is pinned and required.**
    `.dotmac/standards-profile.json` names the enrolled authority and fully typed
    contract surface, and pins the accepted Governance source by exact commit.
    The `Dotmac engineering standards` CI job must execute that same immutable
    revision. Mutable tags/branches, copied rules, candidate mode, or a missing
    required check are not substitutes. The schema-9 external-connector ratchet
    is Governance-owned and transitional: this assembly records its measured
    baseline in `docs/external-connector-surface.md`, but never copies the
    detector or treats the ratchet as runtime isolation.
15. **Platform audit actions are declared vocabulary.** Every `vendor.*` action
    passed to `write_platform_audit_event` is declared by exactly one installed
    Vendor feature manifest, and every declaration has a real caller. Kernel
    a68 made the platform writer enforce the manifest registry; the a77 pin may
    not cross that boundary with undeclared actions
    (`tests/architecture/test_platform_audit_actions.py`; ADR-0007).
16. **Vendor licence delivery is transitional and frozen.** ADR-0010 schedules
    its transfer after Deployment Control and before Brand Profiles. Until that
    cutover, preserve only the current logging and authenticated offline-bundle
    paths: do not add network transport, a provider client or credential,
    scheduling, checkpoints, leases, backoff, or another retry owner. The
    Governance connector ratchet must remain at zero. At cutover,
    `dotmac-integration` in Dotmac Integrator becomes the sole owner of
    delivery attempts, retry, health and repair; Vendor retains only private-key
    custody plus thin immutable-artifact and acknowledgement adapters
    (`docs/external-connector-surface.md`; ADR-0010).
17. **Repository-local transition claims must be derived from repository-local
    facts. Release, registry and production-adoption claims require an
    authoritative external oracle.** Fleet rule, approved 2026-08-21.

    A test here proves what this repository contains — declared tables,
    per-file symbol call sites, `pyproject.toml` contents, a decision an ADR
    recorded. It cannot observe a registry tag, another product's cutover, or a
    production row count. Claims of that second kind are permitted only with
    the oracle named in the claim: a release run for "published and
    installable", a `<distribution>-v<version>` tag for "pinnable", the owning
    repository's `EXTRACTION.toml` `adoption_evidence` for "a product runs it",
    a deploy run id plus immutable image digest for "it deployed". Where no
    oracle exists, name the obligation and its owner instead of writing an
    assertion whose shape implies a check it cannot perform — the estate
    measurement in ADR-0011 § 4 is measured by an operator against a target
    Michael names explicitly, never inferred, and no test discharges it.

    **An absence describes a moment**, so it is never cited like a release. It
    is either an as-of observation carrying its coordinates, its date and a
    named refresh responsibility, or it is replaced by the repository-local
    decision it was standing in for. Prefer the second: "this assembly is
    deferred by ADR-0007 § 6" is derivable here and permanent until the ADR
    changes, where "another product has no first adopter yet" is a claim about
    a repository this one cannot see. Brand Profiles is the second form. The
    delivery-target estate is the first: measured empty on 2026-08-21 against
    the host Michael named, and its refresh responsibility is not a reminder —
    it is the under-lock re-check inside the forward revision that measurement
    licenses (ADR-0011 § 4). An as-of observation whose refresh lives in code
    cannot quietly age.

    The rule exists because a declaration called `AWAITING_RELEASE_TAG` asserted
    a distribution was absent from `pyproject.toml`, was described as gating on
    the release tag, and stayed green when the tag was published. It proved
    intent, not availability. `DEFERRED_BY_LOCAL_DECISION` is the corrected
    shape.

    Accepted fleet-wide as `dotmac_governance` ADR 0013 (merge
    `2d711cd594979ba0bc368382b7f5ea69bf21eaa4`, effective 2026-08-22), which
    defines the four oracle kinds and their required immutable coordinates.

18. **Composing an owner is not the same as retiring the writer that shares its
    subject.** ADR-0011's Deployment Control slice is greenfield for plans,
    rollouts, credentials and observations, and a narrow AUTHORITY CUTOVER for
    deployment-target identity — `register_delivery_target` and
    `licence_delivery_targets` held that subject. Classify by SUBJECT and
    WRITER, never by table name: the narrow name avoided the wrong owner LABEL,
    not the ownership.

    Both halves landed together in `v017`, and the seal is narrower than first
    specified. `DELETE` is revoked from `platform_api`; `INSERT` and `UPDATE`
    are RETAINED, because staging resolves against a projection row and an
    unwritable projection removes the delivery path ADR-0010 § 1 requires
    preserved. So the single-writer guarantee here is PROVENANCE plus a ratchet
    — `DeploymentTargetFacts` is constructible only in the deployment adapter —
    not a privilege. Weaker than a grant, and to be described as weaker.

    The inventory is at SYMBOL level with per-file call-site counts in
    `src/vendor_cp/cutover_readiness.py`, ratcheted in both directions and split
    between the write authority and the projection that outlives it. A
    path-level ledger stays green when a function is deleted and its module
    remains, which is the transition that matters. This technique is
    assembly-local and is deliberately not claimed as a fleet standard
    (`tests/architecture/test_cutover_readiness.py`;
    `docs/cutover-readiness.md`).
19. **A backfill is contracted before it moves anything, and its reports carry
    counts, categories and blocker reasons ONLY.** ADR-0012 contracts the
    commercial backfill: the cohort is stated exactly, every enumerated source
    row lands in exactly one of `MAPPED` / `EXCLUDED` with a stated reason /
    `BLOCKED` with a named dimension, and coverage — whether a source could be
    enumerated at all — is a SEPARATE claim, because an unenumerable source is
    an unknown number of rows and not zero.

    **No report emits an identifier, an amount, a label or a timestamp**, and
    that is structural rather than a convention: a report holds a cardinality or
    a member of a closed enum, report enum members carry `auto()` so a member
    value is never text, `Report` has no free-text field, `Count(` is ratcheted
    to one module, and `render()` checks every line against a grammar and the
    declared vocabulary. Stated as WEAKER than it sounds — the alphabet is
    closed, the meaning of each integer is not guaranteed.

    **Row-count parity and target semantic parity are different claims and are
    never collapsed.** There is no combined verdict; an unobserved dimension is
    `NOT_COMPARABLE`, never a quiet `MATCHED`. A transformation returns a
    CATEGORY, never a converted value, and refuses rather than repairs: an
    over-precise amount is not quantized, a differently-cased product code is not
    folded, a 24-month term is not called annual.

    The rehearsal reconciler emits SQL and never connects (deny case D1's
    allowlist stays empty), emits no `GRANT` at all, and its shadow schema is
    declared by no model and created by no revision — so it never reaches
    production. Its replay shape has no timestamp column or surrogate key; the
    PostgreSQL canary owns verification of that shape, while this rule records
    no transient test result.

    **Commercial term translation happens once at the typed Vendor boundary.**
    Commercial Agreements' `expiry_date` is inclusive; `ContractView` exposes
    the first uncovered day as `term_end_exclusive`, and the backfill source
    contract accepts only that named end-exclusive field. There is no
    caller-selectable convention. Full-cohort enumeration must come from an
    exactly pinned, upstream typed paginated agreement reader through the Vendor
    adapter — never a local replacement, a raw module-table query, or direct
    cross-application database access.

    The bounded assembly page walker derives run coverage from the owner's
    final-page sentinel inside one database-enforced `REPEATABLE READ, READ
    ONLY` snapshot; page-budget exhaustion stays NOT ENUMERABLE even when some
    rows were observed. Incomplete source coverage makes row-count AND
    target-semantic parity `NOT_COMPARABLE`, so a truncated count can never
    become green evidence.

    Gate definitions state enforceable conditions, not their current status. A
    gate condition whose evidence is a release run, peeled tag, deploy run or
    adoption citation cannot be recorded as discharged from repository-local
    evidence — rule 17, made structural
    (`tests/architecture/test_commercial_backfill.py`,
    `tests/migration/test_commercial_backfill_replay.py`;
    `docs/commercial-backfill-dossier.md`; ADR-0012). Current evidence and state
    belong in the dossier or the named external oracle, never in this rule.
20. **A surface a framework enables by DEFAULT is still a declared decision, and
    the application is its authority.** FastAPI mounts `/docs`,
    `/docs/oauth2-redirect`, `/redoc` and `/openapi.json` unless told otherwise,
    and `create_app` tells it nothing — so "forgot to think about it" and
    "decided to publish it" are the same bytes. `ApiDocumentationPolicy` makes
    the decision typed and per-environment, split into the two planes that
    authenticate differently and always will: browser pages, which are DISABLED
    in production, and the OpenAPI document, which is served only behind the
    bearer guard `require_platform_admin`. `PLATFORM_BEARER` is not expressible
    for the interactive plane — a browser navigating to `/docs` sends no
    `Authorization` header, so the only way to make that "work" is a session
    cookie, and no documentation route may depend on a cookie-transport guard
    under any exposure. Environment resolution FAILS CLOSED: publishing is
    opt-in by name, and unset, blank, `staging` or a typo takes the production
    policy.

    **The ingress is not the control.** The vhost proxies `/` wholesale ON
    PURPOSE and names no documentation path; the application refuses. An nginx
    `location` is removed by a second ingress, by the loopback container port
    the compose file publishes, or by a block that matches first, and it is not
    reviewed with the application whose surface it claims to define.

    The gate reads the LIVE route inventory rather than the source, and its
    sensitivity case is the one that matters: FastAPI's default configuration,
    planted on a bare app AND on this assembly's own `create_app(build_spec())`,
    must FAIL the production gate (ADR-0016;
    `tests/unit/test_api_documentation_policy.py`,
    `tests/architecture/test_api_documentation_ingress.py`).
21. **The operator surface is an INSTALLED console script, and its exit codes
    are a contract.** The production image installs the wheel; it sets no
    `PYTHONPATH` and copies no `src` and no `scripts`, so production usage is
    `docker compose run --rm --no-deps ops dotmac-platform ...` and a
    checkout-relative invocation has nothing to resolve against. Every version
    the process reports comes from installed distribution metadata, never from a
    literal — `dotmac-deployment-control 0.1.0a4` shipped correct bytes while
    reporting itself as `0.1.0a2`, and the fix is removing the second copy
    rather than keeping two and correcting one.

    **The CLI is an adapter and owns no decision.** Every command names one
    service or query owner in `vendor_cp.cli.owners`; the table is compared
    against the parser in both directions, no mutating owner may live inside
    `vendor_cp.cli`, and no mutating symbol may be claimed by two commands. A
    policy that existed only in the CLI would be a second authority, and an
    operator at a shell would get a different answer from one at a screen.
    Render, apply, observe and rollback are **the published Foundation CLI's**,
    reached through one verbatim passthrough that returns the delegate's own
    status; re-growing any of them here is a second deployment engine.

    **Narrow CP schema-transition exception (2026-10-24):** a one-shot CP
    database schema transition may compose through the existing CP owners under
    the D16 source-contract amendment. This exception does not authorize a
    generic render/apply/observe/rollback engine or a product deployer; the
    Foundation CLI continues to own those operations. Michael approved removing
    hard line-count gates for this keyless cutover on 2026-10-24. Source counts
    remain advisory and transparent; scope, owner reuse, security, meaningful
    tests, independent review and actual migration/restore/readiness proofs
    remain binding. Size alone requires no additional approval and never
    substitutes for those checks or explicit live-cutover authorization.

    **Committed-migration continuation amendment (2026-10-26):** the existing
    CP owners may implement a separately typed continuation from a verified
    committed migration and failed candidate prerequisite. Historical evidence
    retains its original request and nonce; fresh protected authorization and
    an exclusive claim in the original attempt store control the suffix.
    The application target cannot change, DDL and capture cannot replay, and
    the original V1 and pre-restore held-context contracts remain closed.
    This source-and-test amendment grants no live activation or publication.

    **Failed-candidate recovery amendment (2026-10-26):** Michael approved
    source implementation and isolated tests for one separately typed successor
    of a contained failed committed V1 candidate attempt. The old transition
    contracts remain non-resumable. The successor verifies the original migration
    prefix, spent claim, failed authorization/execution and equal quiescence
    evidence; it requires the unchanged full frontier and no later-stage evidence.
    A deterministic exclusive claim in the failed canonical store, derived from
    its protected Installation and invocation, permits one generation only. The
    original store, claim, backup and application target stay immutable. Existing
    fence and candidate/readiness/ACL/routing owners perform the suffix; capture,
    restore and migration cannot replay. The actual SQLAlchemy/psycopg password
    installer requires isolated PostgreSQL authentication and cleanup tests.
    This amendment grants no CI build, publication, host installation, fresh
    authorization dispatch or live execution.

    **Bounded V2 source amendment (2026-10-27):** Michael approved a
    separately versioned plan, request, context and receipt for exactly one
    failed `CpFailedCandidateRequestV1` predecessor. V1 remains limited to a
    failed committed V1 predecessor, including its second-generation refusal.
    V2 revalidates that complete V1 ancestry with its existing spent claim,
    validates the latest failed V1 authorization and execution window under its
    actual schema, and derives the exact latest store closure from validated
    records. The new create-only claim uses the original frontier key plus
    the latest failed request digest and nonce, independent of fresh context,
    store, authorization or protocol choices. Ancestor bytes, original backup,
    ACL/grants, target and measurement remain fixed; V2 predecessors refuse.
    The existing admission, fence rebinding and common suffix owners remain
    the sole execution owners. This approval covers source, tests and review
    only; it grants no CI/build/publication, installation, authorization
    dispatch, native attempt, claim deletion, capture, restore or DDL replay.

    **Finite post-ACL source amendment (2026-11-04):** Michael approved
    source preparation, a draft PR, hosted CI and independent review for one
    separately typed successor of a contained failed V2 request that retained
    candidate cleanup, a pre-routing receipt and ACL restoration. V1 and V2
    remain closed; this is not unrestricted recursive recovery. The successor
    validates the complete retained frontier, authorization and execution,
    every ancestor and spent claim, the current fence and fresh post-containment
    catalogue/quiescence measurements. A deterministic exclusive claim binds
    the failed V2 request and nonce across fresh contexts, stores and
    authorizations. The canonical failed installation and claim store are
    derived from that signed request's operator revision under the fixed
    product-owned installation root; repinned clones cannot select another
    physical claim owner. Changed or unavailable measurements refuse under this
    amendment; no drift exception or mutation-free ACL-open interval is assumed.
    Existing fence, cleanup, ACL, readiness, receipt and routing owners retain
    execution. Full-runtime relay readiness uses its existing durable heartbeat
    and queue/delivery health owner with relay expected, while retaining app
    Docker health, immutable input/image checks and the ledger/routing gates.
    No process-only relay success or second heartbeat policy is introduced.
    This source/hosted-test approval grants no merge, release/publication,
    production host action, installation/configuration, authorization dispatch,
    native attempt, credential ceremony, capture, restore or DDL replay.

    **Adjudicated post-ACL source amendment (2026-11-05):** Michael approved
    isolated source implementation, a draft PR, hosted CI and independent review
    of one separately typed manual maintenance/adjudication path. The strict
    post-ACL request, context and receipt remain closed and continue to refuse
    changed measurements. Source approval does not accept live operational risk.
    A later protected human authorization must explicitly acknowledge the
    unavailable historical interval and bind the original baseline, exact
    reviewed present measurement and heartbeat row-set commitments, complete
    difference, failed invocation, all retained ancestry and spent claims.
    The strict and adjudicated protocols share one canonical successor claim
    domain; another context, authorization, protocol or store cannot create an
    extra attempt. Fresh complete measurements before and after writer stop
    must match the reviewed present boundary exactly. That prospective boundary
    never replaces the historical baseline. Receipts preserve the unavailable
    baseline-linkage, attribution, intermediate-write, business-row-equality and
    harmlessness assurances rather than calling adjudication forensic proof.
    Existing execution owners remain authoritative; no blanket heartbeat
    exclusion, statistics reset, data repair, capture, restore or DDL replay is
    introduced. Nonempty or unclassified warning output remains refused. This
    source-only amendment grants no merge, release, runtime qualification,
    host action, installation/configuration, authorization dispatch or native
    execution, and renews no expired proof or consumed authorization.

    **Adjudicated successor source amendment (2026-11-28):** Michael approved
    exactly one recursion level (W1) for R': the contained failed adjudicated
    attempt of 2026-11-28 may be consumed once by one separately typed successor
    request, context, claim and receipt. This reverses the earlier rule for that
    single attempt only. R' failures are NOT predecessors. No failed or
    incomplete R' attempt (its context, request, claim or receipts) is accepted
    as a recovery predecessor by any strict, adjudicated or successor verifier,
    so recursion is closed. A complete R' receipt is history only as the
    previous-receipt anchor of the next ordinary transition. The successor
    shares the existing attempt-key domain; its claim is created exclusively in
    the store derived from the signed operator revision and never in an earlier
    generation's store. The ACL-open interval stays an unattributed policy
    decision: every `unavailable_assurance` field is false, including
    external-effects exclusion. The present measurement, heartbeat row set and
    fence are re-read live before and after writer stop and must equal the pins
    in the signed request. This source-only amendment grants no merge, release,
    host action, installation, authorization dispatch or native execution.

    **`3` and `4` are different numbers and stay different**, including through
    `docker compose run`, which propagates the container's status unchanged. An
    owner refused and there is no evidence look identical from outside and mean
    opposite things about whether to retry. `6` is separate from `3` for the
    same reason one level down: `0.1.0a4` reported a digest ENCODING difference
    as "the plan changed after approval" — a formatting bug wearing a tampering
    refusal, which looks like the system working.

    **A secret arrives through a held file or stdin, never argv.**
    `/proc/<pid>/cmdline` is world-readable for as long as a process lives, and
    a registration token leaked into a transcript on this fleet exactly that
    way. The guard builds the real parser and inspects every option name; a flag
    added tomorrow in a module nobody thought to grep is the one that would
    leak. No secret value is ever printed.

    **The production shapes are ratcheted SET-shaped and two-directionally.**
    `src/vendor_cp/installed_surface.py` records the matched TEXT of every
    surviving occurrence of a `PYTHONPATH` pointing at `src`, an interpreter
    handed a path under
    `scripts/`, an `ops` container handed a script path, rsync of executable
    deployment assets, and checkout-relative production commands — each with why
    it is still there and what retires it. Text rather than a count, because a
    count survives a SWAP (one path retired while another gains the same
    ability), and the swap is the move worth catching. The sanctioned side is
    checked by IDENTITY: `sanctioned_entry_points()` reads the console-script
    names the installer recorded and never writes one down, an unresolvable
    distribution is UNMONITORED rather than a pass, and installed-or-not is
    deliberately absent from the baseline. Both directions of sensitivity are
    proven — a planted violation fires, and the conforming replacement form
    stays silent (`tests/architecture/test_installed_cli.py`;
    `docs/operations/installed-cli.md`).

    **The clean-install acceptance runs against the built image, and step 3 is
    the load-bearing one.** Build the wheel, install into an empty environment,
    remove access to the repository root, run every documented command's help
    and safe diagnostic path, prove nothing imports from a checkout, prove no
    duplicate mutation owner exists. "Remove access to the repository root" is
    satisfied structurally rather than by a flag, and the proof resolves each
    module's `__file__` against `sysconfig`'s `purelib`/`platlib` — a canary run
    against a checkout passes for the wrong reason, which is exactly how the
    `a4` defect survived.

22. **A candidate is accepted before it is published, and the ORDER is the
    contract.** Select an exact protected-main revision; verify required CI
    succeeded on it; build ONE local candidate; record its config digest, layer
    digests, RootFS chain, source revision, lock digest and Dockerfile digest;
    test THOSE EXACT BYTES; publish the same config and layers; read the
    immutable registry digest back; prove the registry holds what was accepted;
    emit a receipt. The previous pipeline pushed and then smoked, so a failing
    smoke left published bytes nobody had accepted, with no way to unpublish
    them and every consumer free to pin them. The read-back must LEAVE the
    runner — comparing a local tag with itself is a tautology that reads exactly
    like a proof — and no `docker push`, nor even a registry login, may appear
    before acceptance.

    **A pasted identifier is not evidence.** Manual dispatch verifies seven
    properties of a named CI run: repository, workflow, terminal conclusion,
    protected main and not a fork, 40-character SHA, still current main, and
    every required gate completed and passing. The last is the one that matters
    most — **a workflow reports success at the run level when one of its jobs
    SKIPPED**, so a gate that never ran looks identical to one that passed.
    `skipped` is refused by name alongside the other non-passing conclusions,
    enumerated rather than written as "anything but success". Gates are read as
    CHECK-RUNS at the SHA, because the required set spans several workflows. And
    a pasted image digest is refused too: the deploy path requires the release
    receipt binding those exact bytes to that exact revision.

    **The candidate battery tests the artifact, not the checkout**, because the
    defect class is an artifact that disagrees with its source. The historical
    source is a disposable fixture rebuilt from pinned Git source, not the
    byte-identical previous release or a production dump. Its installed
    migrations construct v016 SQL; real capture and fresh-cluster restore then
    feed the exact candidate's public native transition owner. Both ownership
    lanes remain sensitive: the correctly owned restore must upgrade, while the
    `postgres`-owned restore must receive `source_role_owner_mismatch` from
    the host source preflight `_observe` before DDL, with heads and catalogue
    unchanged. A separate rollback-only `CREATE SCHEMA`
    probe as `app_admin` succeeds in the correct-owner lane and requires
    SQLSTATE `42501` naming `permission denied for database` and the wrong
    database in the other lane. This splits native admission from PostgreSQL's
    privilege cause without weakening either proof. GitHub authorization uses
    an explicitly synthetic protected verifier boundary; the report does not
    claim protected-environment issuance, full host acceptance or routing.
    Readiness runs its NEGATIVE case first, with liveness as a positive control,
    because a probe returning 200 unconditionally passes a positive-only test.

    **Readiness is the assembly's, liveness is the kernel's.** `/health` does
    not touch the database by design, and `up -d app --wait` was satisfied by
    it — so a container that could not reach its database reported healthy and
    the deploy was declared successful. `/health/ready` is published under every
    profile and withheld by none: a probe with an off switch is not a probe
    (this repository's ADR-0018 — not `dotmac_starter_mt` ADR-0018, which
    rule 13 cites; `tests/architecture/test_candidate_before_publication.py`,
    `tests/unit/test_readiness.py`; `.github/candidate/`).

23. **The accepted descriptor is a promoted candidate, never a hand edit — and
    it has two halves that advance on different events.** ADR-0017 § 2 and its
    2026-08-31 amendment (§ 8). `deploy/product.toml` holds the exact bytes of a
    candidate under `deploy/candidates/` that `deploy/descriptor-promotions.json`
    records as promoted; the comparison is byte for byte, a promoted candidate is
    immutable, and a change means a NEW candidate plus a promotion entry. Editing
    the accepted descriptor to agree with a database makes the database the
    authority and the descriptor a transcript of it, and once that is ordinary
    the next DRIFT is indistinguishable from the next CORRECTION.

    **A candidate's database declarations are DERIVED from the migrations that
    produce them**, never transcribed from a catalogue read: the composed
    revision graph's effective heads (graph heads minus every `depends_on`
    target, because Alembic prunes a subsumed dependency from `alembic_version`),
    the schemas the composed lineages create, and the privilege changes the
    revisions perform. A descriptor copied from a database can only ever agree
    with that database, including where it is wrong. Agreement with a measurement
    is the confirmation, not the method.

    **The image half must not run ahead; the database half must not fall
    behind.** A create-only operation advanced the database on 2026-08-31 and
    promoted nothing, and the descriptor spent a day declaring five module
    schemas against a database holding seven. A promotion records which sections
    it changed and which application values it carried forward, so one that
    advances the image cannot arrive disguised as a database repair.

    **Drift is checked in BOTH directions or it is not checked.**
    `dotmac-platform admin descriptor-drift` reports declared-but-absent AND
    present-but-undeclared over schemas, migration heads, roles and effective
    privileges. The second is the one that sees an operation nobody declared:
    every declared object still existed the day this happened. It connects to
    nothing — the target-side read is the existing catalogue capture, and deny
    case D1's allowlist stays empty — and both directions are planted and
    observed, alongside a matching pair that must PASS and a compared-subject
    count that makes a vacuous run visible
    **And the descriptor's PROSE is monitored too.** `deploy/product.toml`
    argues at length for what it declares and sat outside every prose guard,
    because `test_stale_claims.py` scanned `.md` and `.py` under six roots that
    did not include `deploy`. Its header stated an atomicity rule and a list of
    unapplied revisions that the bootstrap falsified, and no check could see the
    claim (`tests/architecture/test_descriptor_promotion.py`,
    `tests/unit/test_descriptor_drift.py`, `tests/architecture/test_stale_claims.py`;
    `docs/operations/descriptor-reconciliation-2026-08-31.md`).
24. **The kernel pin is DERIVED and EXECUTED, never compared by eye.** The
    census of 2026-08-30 recorded each composed module's declared kernel floor
    and then declined to upgrade the numbers by repeating them; this is the
    upgrade. Three facts are derived and none is written down twice: the exact
    pin comes from `pyproject.toml` (any shape but an exact version is refused —
    a range makes the running kernel a resolver outcome), each composed
    distribution's floor comes from its INSTALLED artifact's `Requires-Dist`,
    and the mutation target comes from the private index rather than from
    arithmetic, because the index has gaps and a version that was never
    published fails a lane while reporting it proven.

    **The pin equals the highest floor anything composed declares.** Too LOW is
    `dotmac-deployment-control 0.1.0a5` — byte-perfect artifacts that could not
    boot, because it imported a kernel module its declared floor did not
    require. Too HIGH is a kernel upgrade taken on nobody's behalf, which still
    owes the migration rehearsal a kernel upgrade owes. A hash comparison proves
    you got the published bytes; it cannot prove they import.

    **The assembly's own imports join that maximum, and the premise is
    executed.** Governance ADR 0021 § 10.1 (settled 2026-09-01, `d46d3a6`): the
    effective floor is the maximum of (a) every composed distribution's
    installed `Requires-Dist` and (b) this assembly's own declared direct kernel
    constraint. That contribution is read from the assembly's OWN SOURCE, never
    from its declaration — the declaration IS the `==` pin, and a maximum that
    takes the pin as its own third input returns the pin and proves nothing.
    § 10.1's own sentence is the rule: a planted assembly import first shipped
    ABOVE that floor must turn the lane RED, planted separately from the
    composed-set plants and producing a DISTINCT finding. (The governance
    revision pinned in `.dotmac/standards-profile.json` predates § 10; the
    binding text is ahead of the pin and repinning is a separate rule-15
    change.) Equality with the composed maximum alone is correct only while
    (b) sits at or below (a) — true today, and true by COINCIDENCE. That
    coincidence may not remain an unstated premise: `assembly-satisfied`
    requires every kernel module and every top-level name `src/vendor_cp`
    imports to be provided by an installation of the effective floor, and a
    planted assembly import of a kernel name first shipped above it turns the
    lane red. When the premise dies, the answer is to record the assembly as a
    floor contributor and move the pin — never to loosen the equality. The
    refusal distinguishes a missing kernel symbol from a missing ENVIRONMENT
    dependency, because conflating those is how a boundary defect gets
    attributed to the wrong artifact.

    **The rule's subject is three named values, not one implied one.**
    `composed_distribution_maximum()`, `assembly_import_floor()` and
    `effective_kernel_floor() = max(the two)`; the pin equals the third. Before
    they were named, a reader could not tell whether the assembly had been
    considered and found to contribute nothing or simply never asked.
    `assembly_import_floor()` is `None` while every kernel name the assembly
    imports sits at or below the composed maximum — a MEASURED emptiness, not an
    assumed one — and a declared floor entry at or below that maximum is refused
    because it raises nothing while claiming to.

    **The assembly's import inventory is scanned BY PROPERTY and compared with a
    CLOSED declaration.** By property because `src/vendor_cp` carries executable
    Python that is not named `.py`: a `*.py` glob missed `dotmac_kernel.security`
    entirely and four names out of `dotmac_kernel.db`, all reached from
    `.pyprogram` payloads this product's interpreter runs — the same
    extension blindness rule 25 names, in the file that computes the floor.
    `is_python_source` is imported from `tests/architecture/python_entrypoints.py`
    rather than copied. Closed because a scan compared only with itself agrees
    with whatever the source says: `ASSEMBLY_KERNEL_SYMBOLS` is the reviewed
    half, compared by SET EQUALITY in both directions, so a symbol swapped for
    another symbol — identical count, different set — still fails. A name the
    scan finds and the declaration lacks has no established first-shipping
    version, and is REFUSED rather than passed: "we did not look" may not exit
    the same way as "we looked and it is fine". Every declared name is then
    resolved against the INSTALLED artifact, never a sibling checkout, and the
    lane ends by importing `vendor_cp.main` — because a symbol that survived
    with a changed signature satisfies every name-level check and still will not
    boot.

    **The mutation lane installs the newest version the pin excludes and
    requires this assembly to fail on it** — and to fail for the RIGHT reason:
    the traceback must name a `dotmac_kernel` module that installation was
    MEASURED to be missing, compared against the real files of a real install
    rather than against a hand-kept version-to-module table whose missing row is
    invisible. A lane satisfied by any non-zero exit is satisfied by a typo'd
    index URL. Every version and module name in the workflow is derived; a
    literal there is how a lane keeps passing after it has stopped testing
    anything, and the architecture test greps for both.

    **A kernel version stated in canonical prose is checked against the pin.**
    `docs/ARCHITECTURE.md` and the pin-state table said `0.1.0a77` for as long
    as the pin had been `0.1.0a98`; nothing broke and nothing could see it.

    **A published version is not blamed for a boundary its predecessors share.**
    Kernel a98, a99 and a100 reach a product-owned PostgreSQL driver on the
    public `create_app` symbol identically; a100 regressed nothing (measured
    2026-09-01, when a98 was the pin), and the repair is a101. Operational functionality and
    independent artifact adoptability are different properties with different
    oracles, and a pin may not name a version that has not been published
    (`scripts/kernel_floor.py`, `tests/architecture/test_kernel_floor.py`, CI job
    `kernel-pin`; `docs/operations/kernel-a100-assessment-2026-09-01.md`).
25. **Every table is classified, and the grant is what enforces it.** Ruled
    2026-09-04: *"for first production, explicitly classify every table.
    Authoritative control/evidence records use enforced retain: no automated
    hard deletion and no `DELETE` for online roles. Any transient table that
    does not fit must receive an explicit policy rather than inheriting this
    one. New unclassified tables fail admission."*
    `vendor_cp.data_governance` (`PlatformDataGovernanceV1`) is the one owner.

    **Two enforcements, and only the second is enforcement.** "No automated hard
    deletion" is a claim about code: every row-deletion site in this repository
    and in the seven composed distributions is enumerated in `DELETION_SITES`
    and held two-directionally by a scan that derives its own coverage, so a
    kernel repin adding one fails the build and a site that disappears fails it
    too. That is real and it is still weaker than a privilege, because it sees
    no `psql` session. `REVOKE DELETE, TRUNCATE` from `platform_api` and
    `app_user` on every governed table is what PostgreSQL refuses on, and it is
    read back through `has_table_privilege` in the same transaction — issuing a
    `REVOKE` proves a statement ran, not that a privilege is gone (vendor `v012`,
    `v013`, `v014`, `v017`). Two escapes a table grant does not close are checked
    on the live catalogue rather than assumed: an `ON DELETE CASCADE` runs with
    the referencing table's owner's privileges, and a `SECURITY DEFINER`
    function runs as its owner.

    **Retain is never inherited.** A transient table gets a policy of its own.
    `LIFECYCLE_DELETE` names the deleting owner AND the trigger and KEEPS the
    online `DELETE`, which the enforcement then proves in the positive
    direction — a revoke checked only where it should bite is satisfied by
    revoking everything. `SUPERSEDED_IN_PLACE` is for a current-state gauge
    replaced by `UPDATE`: not a record, so not retained, reaching the same grant
    by a stated route rather than by default. Today that is
    `public.feature_flag_overrides` (the platform console clears an override by
    deleting the row) and `public.domain_settings` /
    `public.relay_heartbeats`.

    **Coverage is derived; the DECISIONS are enumerated** — rule 10's shape.
    Nothing lists which tables get checked: `enforce_retention` reads
    `pg_class` and holds what it finds against `GOVERNED_TABLES` in both
    directions. An unclassified table refuses; a classification the database no
    longer has refuses too. Admission fails at two moments for two reasons: CI
    fails the build when a migration creates an unclassified table, and the
    deploy refuses inside the composed upgrade's single transaction — which is
    the half that still holds when the table arrived from a repinned module
    rather than from this repository.

    **Retention PERIODS are not decided here.** "Enforced retain" as ruled needs
    none. A future decision to dispose of anything on a schedule is a policy
    change in `GOVERNED_TABLES` plus a disposer with a named owner, and it will
    have to move a table out of `ENFORCED_RETAIN` to get the privilege it needs
    (`src/vendor_cp/data_governance.py`, `alembic/env.py`,
    `tests/unit/test_data_governance_decisions.py`,
    `tests/architecture/test_no_automated_hard_deletion.py`,
    `tests/migration/test_data_governance_catalogue.py`).
