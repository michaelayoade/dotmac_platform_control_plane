# Reviewed private artifact producer — normal-input source preparation

<!-- kernel-pin: snapshot -->

This baseline handoff records the reviewed source of 29 November 2026.
A later dependency-pair decision must refresh its explicit profile and evidence.

The finite operator route is live and its merge/main-CI evidence is recorded in
`ci-bootstrap.md`. Normal producer activation is still held. Source tests cannot
prove GitHub environment restrictions, token custody or a live registry request.

`private-artifact-produce.yml` is a main-only dispatch with the literal
`dependency-bundle` environment. That environment must enforce the selected
branch **main only**, required review and self-review policy as supported, before
credential delivery. A workflow guard is defence in depth: a branch supplies its
own dispatch workflow bytes, so source checks alone cannot protect a token.
No repository/organization token fallback is allowed. The dedicated account is
`cp-bundle-reader`; a bounded prior read/revoke proof exists, but it grants no
standing-token or new dispatch authority. The manual `kernel-lock.yml`
dispatch is the only other workflow that uses this environment secret, under
the same main-only branch rule and reviewer gate.

Trusted CP main imports the Workspace binder at immutable revision
`baa69b8291d77897553694c359bd8bb9906915ea` after checking its exact source hash.
The binder reads only the reviewed PR's manifest/lock as API data and confirms
the head before and after retrieval. Candidate code, build backends and package
installation never run in the credentialed job. The fixed historical checkout
`348c31315efaaca9ea23ea7c025d137a3afaad74` supplies only its verified pair as data.

The current normal-input profile admits only the existing a17 manifest
`57eb78949f1b652614ba0670a09a9d6814d4149d2f61c4e403d1a6b50d3d9e78`
and historical manifest
`06f21ab12967c387af5f9792530cfc66c7b590cfeedd75ff6e1450dcfd7f75db`,
each with lock
`92a147efe3c1cd5c7997d2eb5e982342b40ac3e0e604e1d4837829f8fc0a9301`.
Seven fixed private versions and fourteen wheel/sdist identities remain closed.
The existing transfer owner freshly acquires those files and the separately
reviewed a99 wheel/sdist pair. The existing kernel-floor owner derives a99 from
both full fresh kernel pages; unexpected index movement refuses.

The uploaded artifact contains `normal-inputs.json` and exactly 27 data files:
sixteen archives, seven unfiltered upstream pages and the two dependency pairs.
The manifest binds every size/hash and the existing receipt's repository,
reviewed PR/head, binder revision/hash, trusted main SHA, workflow ref/SHA/file
hash, manifest/lock hashes, run ID and attempt. Raw pages are freshly acquired
and hashed; old bootstrap bytes never acquire normal producer provenance.

The registry token arrives only in the acquisition step. A temporary mode-0700
HOME and mode-0600 netrc use the explicit reader identity; curl inherits no token
variable. Cleanup restores the prior HOME. The existing scanner receives that
same identity so raw, percent, token-base64 and Basic-auth encodings agree with
actual authentication. It scans every final bundle file before upload. This is
partial defence in depth: it does not inspect compressed archive contents or
all possible encodings. Sdists remain opaque data and are never executed.

Consumers independently query GitHub for the selected successful main dispatch,
exact attempt, workflow/repository identities and artifact expiry, digest and
size. An external operator profile pins producer SHA and workflow hash. Receipt
self-consistency alone is insufficient. Download strips authorization at the
validated artifact-storage redirect; bounded extraction refuses duplicates,
unsafe names/types, unexpected files and changed bytes. The actual consumer
checkout must match the reviewed head/event relationship before extraction.

Source acceptance requires negative metadata/archive/identity/credential tests,
shared-installer restoration checks and every ordinary hosted gate. Live
activation then requires a reviewed packet for the main-restricted environment,
dedicated credential custody, alternate-ref refusal, one producer dispatch and
all admitted consumers, the image workflow among them. Publication is open for
one reviewed merge commit only and closes itself at the next merge. Retire
the finite route only after that evidence; separately admit and requalify a18.

## Reviewed baselines

The producer and the consumer admit more than one immutable baseline. A baseline
is selected only from the exact (manifest sha256, lock sha256) pair; no input,
variable or workflow option chooses one. The original baseline is unchanged.
A second baseline adds the approvals `0.1.0a10` archives and its own pair; the
fixed historical pair stays, and the former main pair is not carried by it.
A baseline whose identities are not yet filled in is never selected.
