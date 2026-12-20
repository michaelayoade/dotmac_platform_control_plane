# CI dependency inputs and finite bootstrap

<!-- kernel-pin: snapshot -->

PR #275 merged as `8a3d501edb1cc9b2b91514ee148ff3ec4ee67fbd` on
29 November 2026. Its protected-main CI run `46253916090` and all eight normal
check contexts passed. The CP repository secret projection `FORGEJO_READ_TOKEN`
was removed without reading its value or revoking any underlying shared token.

The public data-only prerelease `ci-bootstrap-inputs-20261129` contains the fixed
`proposed-bootstrap-inputs.zip`, SHA256
`ec07a9282799ea2a476905536a0dae8097d9ebc0cfc0391e55b922f8c1227329`.
Its 28 members are sixteen package archives, seven full captured upstream index
pages, two manifest/lock pairs and an input manifest. Anonymous download and the
closed membership were verified. Public copies may persist.

This operator route expires at **2026-12-06T00:00:00Z**. Its provenance remains
`FINITE_PUBLIC_OPERATOR_BOOTSTRAP`, with `normal_producer_admission=false`.
`CI_BOOTSTRAP_APPROVED_HEAD` binds its reviewed checkout/event; missing approval,
expiry or changed bytes fail CI. It does not establish normal producer admission.
The genuine excluded kernel a99 artifacts came from Starter run `33361078471`,
artifact `9746711674`; its annotated tag is unsigned. The full kernel page is
retained so the existing kernel-floor owner derives the mutation version.

The normal-input successor is source preparation. With no
`CP_PRIVATE_INPUTS_PROFILE`, the consumer retains the independently validated,
unexpired operator route. A configured profile selects exactly one normal
producer run and attempt; any admission failure stops the job without fallback.
The profile contains only `run_id`, `run_attempt`, `producer_sha` and
`workflow_sha256`. It is an operator-set repository variable, never a token.
The normal artifact must bind the reviewed PR/head to the actual consumer
checkout and event. Changing a dependency pair needs a separately reviewed
profile; this source still admits only the a17 baseline and historical pair.

All six CI consumers use the same admission entry point. Fetch receives only
GitHub's read-only job token, confined to that step; installation receives no
registry or GitHub credential. The existing loopback mirror, wheel-only Poetry
install, isolated child environment and exact pair restoration are shared.
Normal provenance and finite operator provenance have separate validators.

The image and historical fixture consume a read-only named data context. The
historical fixture records its original and overlay Dockerfile/tool hashes;
it is rebuilt from pinned source, not previous accepted-image continuity.
Issuer and installed-SSH tests retain their existing boundaries and wheel pins.

The image workflow starts by hand only, on main, and stays behind the
`production` environment. Its first step admits one merge commit only: the one
whose first parent is written in the workflow file. The next merge has another
first parent, so the route closes itself. It also refuses a rerun, a typed
revision that differs from the checkout, a commit that is not main's live tip
(read from the API at the start and again just before the push), and a revision
that already has a receipt or an image. It builds from the admitted inputs, as
the CI image job does, and no registry secret is named. No publication or
deployment authority follows from CI green. Normal reader/environment
activation, alternate-ref denial, producer dispatch, admitted consumer proof and
retiring the finite route require their separately reviewed operational packet.
Never restore the legacy credential or extend the bootstrap as rollback.

The separately signed a18 source candidate remains outside this a17 handoff.
All prior receipts, source, archives, recovery artifacts and images are retained.
