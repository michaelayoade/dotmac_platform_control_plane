# Official candidate installer — source preparation only

This separate installer derives from frozen historical helper SHA256
`2f7920fa79fc88e5a5693e449f17fdde67fc36dfd42169c922f4fa45716e7fd6`.
The historical and unpublished local-candidate helpers remain unchanged. This
preparation has not installed dependencies, built or qualified an image, or
established runtime adoption, prior-image continuity, publication or deployment.
Only AST/static checks were performed; no imports, tests or operational actions ran.

The coordinator reports genuine Poetry qualification of the official pair under
`resolver/official/real-resolution-evidence/pair/`:

| Input | SHA256 |
| --- | --- |
| `pyproject.toml` | `ae8a173e7926fee19d8d04d294eaf45f0638ff14e2c83659229f42811526658f` |
| `poetry.lock` | `600ce77f0e7981656428de11f84f6b36d2e469773c1fed919a335ab06c98da66` |
| EF80 `kernel_lock.py` owner | `ef80e927e1aefba218ec528ac165d2b2c590645dfa9ab1f24b080e2b186ed27d` |
| Control a18 wheel | `a3d297c819da2a5fda8a6656060d68e20c3a67e09a327eefb30c0c93aec7eced` |
| Control a18 sdist | `681291a1951d6b3927b5235f53d1e0125f7f645549f541610be5b3a3a87ab590` |

The official artifact filenames are
`dotmac_deployment_control-0.1.0a18-py3-none-any.whl` and
`dotmac_deployment_control-0.1.0a18.tar.gz`. Their published source is
`b48ebb9f824fa2a63adca33491308431bebd13ab`, tag object
`8a9c712536f56cdb72f551b5e1f57de634d8c937`, publisher run
`45582723136`, verifier run `45585825504`, existing read-only GitHub artifact
`15007922748`. The coordinator binds the immutable publication record,
acquisition receipt and separate acceptance SHA256
`0b7da025c88f6cf14f4653dea818ccc5af34fc1543fd9c9c21285ec89504ffdd`.
That official artifact provenance is separate from the twelve unchanged selected
artifacts supplied by the accepted original fourteen-artifact R2 registry
operator bootstrap. Neither route becomes normal protected-producer admission.

The pair retains 54 packages, Kernel `0.1.0a100`, Control `0.1.0a18` with both
official files, and canonical Forgejo sources for all seven private entries.
The manifest has only the normal explicit Forgejo source. There is no local
candidate source, optional profile or second backend.

Use the existing unchanged `prepare_overlay.py` with the canonical Dockerfile
SHA256 `6e8d895d0aece83391c6198e3766d9b2bcfcde79c5874b9398b201c970823340`.
It replaces only the known install RUN and preserves all other bytes, including
the AMD64 assertion/checksum, pinned bases, canonical wheel build, installed
profile, migration heads and runtime instructions. No E16 runner or product
source changes belong to this adapter preparation.

The coordinator stages a separately inventoried local BuildKit named context
`a2-inputs` with readonly `index/` and `tools/`. Put this reviewed
`official_candidate_install.py` at `tools/candidate_install.py`, because the
unchanged overlay invokes that mount filename. Bind its actual blob hash and
official profile in context metadata; never label it as either frozen predecessor.
Also stage the unchanged EF80 owner at `tools/kernel_lock.py` and exact config:

```json
{
  "manifest_sha256": "ae8a173e7926fee19d8d04d294eaf45f0638ff14e2c83659229f42811526658f",
  "lock_sha256": "600ce77f0e7981656428de11f84f6b36d2e469773c1fed919a335ab06c98da66",
  "owner_sha256": "ef80e927e1aefba218ec528ac165d2b2c590645dfa9ab1f24b080e2b186ed27d",
  "index_files": {"RELATIVE_INDEX_FILE": "SHA256"}
}
```

Placeholders are not executable config. Only those four keys are accepted.
`index_files` must bind the exact 21-file official index: fourteen artifacts
under `baseline/files/` and seven package HTML pages under `baseline/simple/`.
Every artifact filename/hash must equal the corresponding qualified private lock
file, and page paths must match all seven private package names. Extra files,
directories, symlinks, source lanes and configurable URLs/commands refuse. Private
wheel/index bytes must never enter Git or CI. Root owns final source commit,
SOURCE_REVISION, context/overlay digests and any authorized image execution.

The unchanged isolation and installation pattern uses
`/opt/poetry/bin/python -I -B`, exact owner bytes before compilation, no candidate
sys.path or pyc, fresh HOME/config/data/cache, credential-shaped environment and
netrc refusal, disabled keyring, app venv `/opt/venv`, binary-only and
re-resolve=false. Poetry uses global `--no-plugins install --only main --no-root
--no-interaction --no-ansi`. It never runs `poetry lock`. Public locked packages
may come from public PyPI; private artifacts have only the local mirror, with no
private remote fallback, secret mount or upload.

The readonly loopback server listens at 127.0.0.1:8899 during installation only.
Only the manifest Forgejo URL and all seven private lock source URLs temporarily
point to `http://127.0.0.1:8899/baseline/simple`; whole parsed transformations
must match expected copies. The unchanged owner computes the temporary Poetry
content hash. `finally` restores the exact original official pair bytes and
hashes before the original canonical wheel build/profile instructions, including
on install failure. The server is stopped. Failure exits nonzero without a
success result.

The installation JSON labels `OFFICIAL_CANDIDATE_DEPENDENCIES_INSTALLED`,
`pair_restored: true`, `temporary_mirror_only: true`,
`control_artifacts_published: true`, `normal_producer_admission: false` and
`image_published: false`. Dependency installation is not image qualification.

The separate ten-test source expects coordinator-supplied read-only data fixtures
at `image/fixtures/official-pair/{pyproject.toml,poetry.lock}`, with the existing
`fixtures/historical-pair/`, unpublished local `fixtures/pair/` and
`fixtures/Dockerfile.original`. It preserves the security, overlay, seven-source
mirror, index-to-lock binding and restoration-on-error checks, and rejects both
historical and unpublished local pairs. Tests were authored but not executed by
this preparing agent. Review, source qualification, final candidate commit and
actual image execution remain with the coordinator.
