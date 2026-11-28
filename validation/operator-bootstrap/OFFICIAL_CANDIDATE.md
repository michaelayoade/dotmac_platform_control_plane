# Official Control a18 resolver — source preparation only

This separate, closed profile derives from frozen local resolver SHA256
`2e5b8ed437f08e18534c77bab05f10166c857a589594210ea60879516c67df62`.
It does not modify or supersede that unpublished local-candidate driver's source,
tests, snapshots, qualification records or artifact identity. No resolver, imports,
tests, build, install, network, credential operation or publication ran during
this preparation. AST/static checks are not lock qualification.

The official release artifacts are immutable inputs:

| Artifact | SHA256 |
| --- | --- |
| `dotmac_deployment_control-0.1.0a18-py3-none-any.whl` | `a3d297c819da2a5fda8a6656060d68e20c3a67e09a327eefb30c0c93aec7eced` |
| `dotmac_deployment_control-0.1.0a18.tar.gz` | `681291a1951d6b3927b5235f53d1e0125f7f645549f541610be5b3a3a87ab590` |

Published source is `b48ebb9f824fa2a63adca33491308431bebd13ab`, annotated tag
object `8a9c712536f56cdb72f551b5e1f57de634d8c937`, publisher run
`45582723136`, independent verifier run `45585825504`, and existing read-only
GitHub artifact `15007922748`. Root acceptance binds the existing full
`publication-record.json` and unchanged quarantined `acquisition-receipt.json`.
That quarantine record is preserved history; separate acceptance supplies the
independent admission. No protected-main producer receipt, current lease or
GitHub environment is invented. Package source equality with tested local source
does not make the official wheel bytes equal the old `17fdb59a...` wheel.

Use the isolated Poetry 2.4.1 Python 3.12 interpreter as a nonroot user:

```
python -I -B official_candidate_resolver.py \
  --source-root /source \
  --baseline-bundle /accepted-original-fourteen \
  --acceptance /baseline-acceptance.json \
  --transfer-receipt /baseline-transfer.json \
  --control-artifacts /official-control-a18/artifacts \
  --official-acceptance /official-control-a18/acceptance.json \
  --official-acceptance-sha256 0b7da025c88f6cf14f4653dea818ccc5af34fc1543fd9c9c21285ec89504ffdd \
  --publication-record /official-control-a18/publication-record.json \
  --acquisition-receipt /official-control-a18/acquisition-receipt.json \
  --out /fresh-output
```

Paths are staging examples, not authorization to execute. `--control-artifacts`
must contain exactly the two artifact files, with sidecars/ZIP outside. The
coordinator freezes the root-owned acceptance hash and all source/context/input
digests before authorized execution. It owns runtime setup, staging and CI. No
private artifact bytes belong in Git or CI source fixtures.

Official acceptance has exactly these fields; IDs are JSON integers:

```
status = ACCEPTED_OFFICIAL_CONTROL_A18
files = exact two-name official SHA256 map above
source_commit = b48ebb9f824fa2a63adca33491308431bebd13ab
tag_object = 8a9c712536f56cdb72f551b5e1f57de634d8c937
publisher_run_id = 45582723136
verifier_run_id = 45585825504
artifact_id = 15007922748
publication_record_sha256 = hash of unchanged publication-record.json
acquisition_receipt_sha256 = hash of unchanged acquisition-receipt.json
operator_only_provenance = true
normal_producer_admission = false
```

The original source HEAD `79735d0d573231723ad4cad2d2348f8dc42ce6c4`, all six
source-file hash bindings, EF80 owner and producer hash remain unchanged.
`producer.closed_plan` runs once on the original a17/Kernel a100 pair, whose
manifest SHA is `22311a7d1927cac7c4ebdef1490a977063c1fed616dedc6672a500c2b61c280c`
and lock SHA is `92a147efe3c1cd5c7997d2eb5e982342b40ac3e0e604e1d4837829f8fc0a9301`.
The R2 operator baseline/transfer acceptance, exact fourteen hashes, 2,427,617-byte
count, original wheel identities and Control metadata checks remain. The a18
result is never fed back through the a17-only baseline producer plan.

Select twelve unchanged non-Control baseline artifacts and the two official
Control artifacts. The readonly index contains fourteen artifacts plus seven
HTML package pages, all in the `baseline` lane. Sdists remain opaque; the existing
wheel gates and binary-only environment prevent source builds. Final manifest
preparation uses only unchanged `owner.replace_dependency_version` for a17→a18;
it retains the single explicit canonical Forgejo source and normal manifest and
declared-version guards. No candidate source or additional index is introduced.

The loopback mirror is temporary. Real `poetry --no-plugins lock` runs once with
the manifest pointing to it. The owner restores the manifest and all seven actual
lock source URLs, with whole parsed document equality checks, then computes and
sets Poetry's real content hash. `poetry --no-plugins check --lock` and final normal
manifest/declaration checks must pass. Final serialized documents refuse candidate
lane names and localhost/loopback references. A restoration failure refuses
qualification; no substitute lock or success receipt is created.

The actual Control entry must retain both exact release files, the unchanged
dependency map and canonical Forgejo source. All other 53 entries and unrelated
top-level/metadata fields remain equal to baseline. The actual lock goes directly
to `owner.drift_problems`, with no memory-only source projection. Existing
`hash_problems`, each private package's `acquired_matches_lock`, wheel identity,
metadata and wheel-only gates apply. The Control dependency map uses the owner's
normalization and exact Kernel floor `>=0.1.0a100`; Kernel remains `0.1.0a100`.
All original source and input/sidecar hashes are checked again before success.

Only the two hash-pinned existing owner/producer helpers execute from baseline
source; no application or private package code is imported by the resolver.
Fresh private HOME/config/data/cache directories, credential-shaped environment
and netrc refusal, cleared ambient environment, isolated/no-bytecode Python and
global Poetry `--no-plugins` retain the secret-free boundary. Only public PyPI
and the local mirror are relevant to resolution; no new acquisition, private
credential, registry fallback, installation or upload occurs here.

Success would write `qualification.json` with `artifact_published: true`,
`normal_producer_admission: false`, `image_published: false`, `deployment: false`
and `image_qualified: false`. Official GitHub artifact input provenance is recorded
separately from the original fourteen-artifact registry operator bootstrap.
This is an official-release lock qualification, not CP normal-producer admission,
image publication, deployment, runtime continuity or final candidate acceptance.

The separate test source uses synthetic bytes and scoped patched hashes, so it
is CI-portable without uploading private wheel bytes. It covers actual-lock
comparison, conditional metadata boundaries, all-seven single-lane index offers,
old local wheel rejection, missing/altered official sdist, sidecar/hash drift,
candidate-source leaks, Kernel/unrelated graph drift and failed restoration.
The actual EF80 dependency-map check accepts `kernel_lock.py` beside the tests,
`/source/scripts/kernel_lock.py`, or the existing sibling source path, always
hash-verified before compilation. Execution and any actual-data fixture staging
remain with the coordinator through the authorized validation route.
