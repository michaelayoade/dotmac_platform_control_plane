# Control a18 input transition — 2026-11-30 snapshot

<!-- kernel-pin: snapshot -->

This is the compatibility-source contract for a reviewed dependency transition.
`pyproject.toml` remains the runtime pin authority. This change does not adopt a18
in the application, publish an image or authorize a deployment.

## Accepted starting point

Main `09be955befd66232d8e452474873dbf5c85ddab0` qualified the normal input route
with [producer run 46390528569](https://github.com/michaelayoade/dotmac_platform_control_plane/actions/runs/46390528569).
Artifact `15363990345`, SHA256
`e08a868cbb2e17f26d8e4b999b32ceaee384e7e72b46a7ca28fdec14c3db32c9`,
contains the exact a17 baseline and excluded-kernel inputs. Four main-push runs
qualified all six consumers and eight required contexts on attempt 2. The finite
approval variable was retired after independent acceptance; its archive remains
historical evidence. An a17 bundle cannot supply the a18 dependency pair.

## Compatibility boundary

Keep the version-1 manifest and its 28-member interpretation unchanged. A
version-2 manifest selects the trusted `control-a18-kernel-a100` definition; an
input document cannot define its own permitted baseline or archive closure.
Unknown schema or baseline IDs, mixed manifest/lock tuples, missing historical
files, additional archives and changed hashes refuse admission.

The four-coordinate producer profile stays unchanged: run ID, attempt, producer
source revision and workflow hash. Consumers still verify the successful main
run, repository, workflow, artifact identity/hash/size/expiry and actual checkout
relationship. A configured normal profile never falls back to finite input.

The a18 definition contains exactly 18 archives: the current baseline's fourteen,
the historical Control a17 wheel/sdist, and the excluded kernel wheel/sdist. Seven
complete fresh upstream pages, two manifest/lock pairs and one normal manifest
bring the ZIP closure to 30 files. Shared artifacts must agree across both locks.
The historical pair and fixture stay fixed. The existing installer owns Poetry,
loopback mirroring, child-environment isolation and original-pair restoration.
Its explicit pair/index seams must install the declared a17 compatibility-main,
a18 candidate and historical a17 pairs correctly; the a18 union must not silently
install a18 while the application still declares a17.

## Published artifact oracle

Control a18 is an immutable published input, not a release made by this PR:

- Source: `b48ebb9f824fa2a63adca33491308431bebd13ab`.
- Annotated tag `dotmac-deployment-control-v0.1.0a18`, object
  `8a9c712536f56cdb72f551b5e1f57de634d8c937`.
- [Publisher 45582723136](https://github.com/michaelayoade/dotmac_deployment_control/actions/runs/45582723136),
  [independent verifier 45585825504](https://github.com/michaelayoade/dotmac_deployment_control/actions/runs/45585825504),
  merged release-record PR #77 and artifact `15007922748`.
- Wheel SHA256 `a3d297c819da2a5fda8a6656060d68e20c3a67e09a327eefb30c0c93aec7eced`,
  477240 bytes; sdist SHA256
  `681291a1951d6b3927b5235f53d1e0125f7f645549f541610be5b3a3a87ab590`,
  432979 bytes.
- Candidate manifest SHA256
  `ae8a173e7926fee19d8d04d294eaf45f0638ff14e2c83659229f42811526658f`
  and lock SHA256
  `600ce77f0e7981656428de11f84f6b36d2e469773c1fed919a335ab06c98da66`.

The retained release build bytes match the authoritative artifact digest. That
establishes published-input identity. A fresh protected producer must still
acquire the actual registry bytes before a new normal profile can be accepted.

## Ordered acceptance and authority

1. Obtain a fresh **v1** normal bundle bound to this compatibility PR's exact
   reviewed number and head. Identical dependency bytes do not make the old
   profile reusable: admission also checks that PR/head relationship. Existing
   accepted bytes may support explicitly labelled fixture tests, which do not
   prove admission of the current checkout. Qualify required CI in a bounded
   temporary profile window and restore the current-main profile afterward.
2. Main merge remains subject to the recorded CP149 freeze and exact reviewed
   merge authority. A later approved non-squash merge must carry the exact
   reviewed head as its second parent and use the corresponding profile for its
   main-push checks. A successor head needs a fresh binding.
3. Prepare the integrated a18 candidate on its own branch, preserving the
   certified Foundation source mapping and signed E5 record. The signature
   certifies its named Foundation files, not a newly integrated CP tree.
4. After exact source/dispatch/public-visibility approval, run the existing
   protected-main producer against the reviewed candidate manifest and lock to
   obtain its **v2** bundle. Candidate code and build backends never execute in
   the credentialed job. Fresh full raw index metadata is public; a previous
   artifact's publication approval does not authorize another upload.
5. Qualify the integrated a18 checkout with that exact profile, actual installed
   versions, original-pair restoration, all required contexts and the existing
   image/native battery. A candidate-bound profile does not admit an older main
   checkout. Testing v2 installation into an a17 fixture proves installer
   compatibility only; it cannot substitute for normal checkout admission.
6. Candidate merge and exact-image acceptance precede any separate publication
   or deployment approval. The unconditional production-image hold stays in place.

Before a profile switch, retain the existing profile if this transition stops.
After a switch, source and profile form an explicit rollback pair: restoring the
old a17 profile alone cannot make an a18 application installable. Retain both
artifacts and all receipts; never retag old bytes or renew the finite fallback.
