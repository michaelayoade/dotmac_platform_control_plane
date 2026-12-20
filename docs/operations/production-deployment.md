# Vendor Control Plane production deployment

The production control plane is `platform.dotmac.io` on the explicitly selected
host `149.102.158.144`. It is a separate third-plane assembly. It does not share
Sub's database, import Sub, or become authoritative for Sub's subscribers. Sub
remains live at `selfcare.dotmac.io`; Vendor consumes only product-emitted,
digest-bound release evidence.

## Build once and deploy by digest

Production never builds from a checkout. `Build immutable production image`
runs on a disposable GitHub-hosted runner, builds from the admitted private
inputs (a named read-only build context; no registry secret), publishes one SHA-tagged GHCR image, and emits
its immutable registry digest. `Deploy immutable image to production` accepts
only that digest shape, requires the `production` environment approval, verifies
the named `vendor-cp-prod` target, and transfers only the deployment adapter.

The host then performs one ordered operation:

1. atomically reconcile the exact assembly-owned, non-secret deployment-profile
   declaration from the versioned template while preserving every held secret
   and operator-owned value;
2. pull the exact digest;
3. run the installed `dotmac-platform deployment candidate-material-probe` for
   `app`, then `relay`, through each existing Compose service with
   `--rm --no-deps -T --entrypoint dotmac-platform`;
4. require the already-running PostgreSQL container to be uniquely identified
   and healthy; the deploy never starts or recreates it;
5. verify that initialization created `app_admin` as a non-superuser,
   `BYPASSRLS` database/schema owner and removed the bootstrap verifier;
6. take and publish a host-local recovery bundle, then verify its on-disk
   `SHA256SUMS` before continuing;
7. reconcile the product-manifest volume to UID/GID 10001 and mode `0750`
   through the isolated, capability-limited `manifest-init` service;
8. run `dotmac-platform admin migrate`, the owner that composes all eight
   lineages, as an installed console script inside the `ops` container;
9. start the relay with `--no-deps`, replace the app with `--no-deps`, and prove
   `/health` and `/health/ready` on the loopback port while declaring
   `Host: platform.dotmac.io`, so the probe passes through the same trusted-host
   boundary as production traffic rather than weakening it for an IP-only probe.

The candidate probes use the pulled immutable image through the existing
`ENV_FILE`/`COMPOSE_FILE` wrapper and the actual app/relay service environment,
including their derived database DSNs and read-only primary signing-key mount.
The accepted runtime shape has one app replica and one relay replica. The
explicit entrypoint bypasses API startup and the relay loop; `--no-deps` keeps
Compose from starting dependencies. A refusal, unavailable CLI or Compose error
stops before database inspection/exec, backup, manifest initialization, migration
or service replacement. Both probe output streams are discarded; the adapter
reports only the affected role and the stopped action.

These are local candidate-material acceptance checks, not database, OpenBao or
network readiness checks, and they do not prove full application startup.
Compose creates one-off containers and may ensure networks and volumes exist,
so the preflight is not mutation-free. The existing forward-only migration and
rollback rules still apply. This hardens the native emergency executor now;
it does not adopt the Foundation V4 lifecycle or advance release Gate 0 or D7.

The official Postgres image creates `POSTGRES_USER=postgres` as its bootstrap
superuser on a fresh volume. The first-cluster initializer creates the distinct
permanent `app_admin` migrator with `NOSUPERUSER`, `NOCREATEROLE`, `BYPASSRLS`,
database ownership, and `public` schema ownership before any kernel or module
DDL. It also creates the kernel's two narrow dispatcher login roles, so later
kernel revisions do not need to grant cluster-wide role authority to the
migrator, then removes the ephemeral bootstrap password. The deploy owner
verifies the final role and ownership contract before backup or migration because
`module_database_roles.v1` fails closed on a superuser migrator. The bootstrap
role never runs an application migration and its password is not retained in
the host environment.

The automatic deployment reconciliation allowlist contains only
`VENDOR_DEPLOYMENT_PROFILE`. It exists because the initial host bundle
predated `production-bootstrap`; re-rendering the complete file would require
OpenBao custody and a broad `sed` would risk secrets. The service refuses
duplicates, changes no other declaration, and preserves mode and ownership.
Release selection remains an explicit operator action: the same service's
`pin-product-release` command validates the complete declaration through the
runtime's canonical parser, changes exactly one product, and atomically
preserves every other byte, mode, and owner in the secret-bearing `.env` file.

The database, product-manifest documents, `.env`, and signing key stay on the
host. The app image and Postgres image are immutable digest references. Neither
PostgreSQL nor the application port is publicly bound; nginx is the only public
entry point. The named product-manifest volume is initialized by the deployment
owner before the app starts: the long-running app mounts it read-only, while the
one-off ops profile is the only UID 10001 process that mounts it read-write.

## Enabling the platform outbox relay on `vendor-cp-prod`

**Authorized by Michael on 2026-09-04 against an explicitly named target:**
`vendor-cp-prod` / `149.102.158.144`. No other host is in scope, and the target
is never inferred.

**Three prohibitions, and they are absolute.** Do not rerun
`deploy/postgres/init-roles.sh`. Do not recreate the PostgreSQL service. Do not
touch its volume. That script runs only when PostgreSQL creates the data
directory; on this host it ran long ago and re-running it is not a repair.
Removing the volume to force initialisation would destroy the database.

**Recover forward, never re-mint.** If the database update succeeds and a later
step fails, RETAIN the record and continue from the failed step. Minting a
replacement password after the role already holds the first one puts the record
and the database into disagreement, and the failure that follows is an
authentication error nobody can attribute.

**No step discloses the value.** Not to a terminal, a log, a ticket, a
transcript or a command line — `/proc/<pid>/cmdline` is world-readable for as
long as a process lives, and a registration token leaked on this fleet exactly
that way. Every verification below is satisfied without reading the password.

### The privileged act is one named operation, not a role grant

`app_admin` stays `NOSUPERUSER NOCREATEROLE`. The ability to install the
dispatcher's credential arrives as
`public.bootstrap_dispatcher_credential(text, text)` — a SECURITY DEFINER
operation that alters exactly one role, named as a constant in its own body,
and refuses every other principal.

**It is not an Alembic revision, and cannot be.** Migrations run as `app_admin`,
a role cannot create an object owned by a superuser, and an app_admin-owned
definer cannot `ALTER ROLE` whatever its body says — app_admin has no
CREATEROLE. That is measured in
`tests/migration/test_credential_bootstrap_atomicity.py` rather than argued
here. So `deploy/postgres/bootstrap-credential-function.sql` is applied BY a
superuser: automatically at cluster initialisation (mounted as an init script),
and **on an already-initialised host as a one-time operator act**, exactly like
the credential itself and for the same reason.

Granting `EXECUTE` on it to the executor's principal is the act that delegates
the capability. A superuser caller needs no grant; a non-superuser executor gets
exactly this one operation on exactly one role, and nothing else. `PUBLIC`,
`app_user` and `platform_api` are revoked by name in the file, so the absence is
stated rather than inherited.

### The recovery-forward steps, in order

The versioned adapter and relay service must be present before this ceremony.
On an already-initialised host, the ordinary deploy refuses to recreate the
database and therefore cannot make a missing dispatcher credential appear.

1. **Mint only the absent relay record with CAS zero.** The operator creates
   `secret/dotmac/vendor-control-plane/production/relay-dispatcher` with a
   generated `dispatcher_password`. KV v2 `cas=0`, so it creates an absent
   record and can never overwrite an existing one — safe against the live
   estate, and the reason a re-run after a later failure is a no-op rather than
   a silent rotation.

2. **Run the bounded adapter on the named host, with held material on stdin.**
   As root on `vendor-cp-prod`, run
   `materialize_production_secrets.py receive-relay-dispatcher --env-file .env
   --bootstrap-sql-file deploy/postgres/bootstrap-credential-function.sql`.
   The adapter verifies `/etc/dotmac-host-id`, requires exactly one running,
   healthy database container, installs the checked-in SECURITY DEFINER
   operation as the container's `postgres` superuser, passes the material to
   `psql` as a bound value on stdin, and never puts it in argv or a diagnostic.
   It then proves correct TCP password authentication and proves a deliberately
   wrong password is refused before atomically appending the one dispatcher
   declaration to `.env`. It refuses to replace or duplicate that declaration.
   If a previous attempt committed the database change and crashed before the
   `.env` write, the install returns `DM105`; the adapter reconciles only when
   authentication with the exact held record succeeds, and never alters again.

3. **Run the approved immutable deployment.** Its migration creates the
   heartbeat table, then it starts the relay and app with `--no-deps`; the
   existing database is never recreated. The relay publishes no
   port and declares no container healthcheck, by decision rather than
   omission — see below.

4. **Verify the authenticated connection and a fresh durable heartbeat.**
   `dotmac-platform relay health` must report a `heartbeat_age_seconds` that is
   small and falling. That single number carries both facts: the relay could
   only have written `public.relay_heartbeats` by connecting successfully as
   `platform_outbox_dispatcher` for the claim and as `platform_api` for the
   stamp. Before step 3 the same command reports `relay_not_running` with
   `relay_ever_reported: false`, which is the before-picture worth capturing.

5. **Verify one real outbox settlement.** A platform outbox event must go from
   `pending` to `sent` by the relay's own action. **Read "What step 5 needs that
   does not exist yet" — there is nothing queued on this host to settle.**

`/health/ready` answering 200 confirms the fresh durable heartbeat:
it is red while the relay is stopped, red while it is wedged, and green only
when the heartbeat is fresh and work is moving.

### Findings against the authorized sequence

Three things the steps as written do not say, each of which stops execution if
it is discovered at the moment it matters instead of now.

**What step 3 additionally requires.** The relay service must be present in the
host's compose file, and `v019_relay_heartbeat` must be applied. Both arrive
with slice 2, and neither is implied by "start the service":

* the host's `docker-compose.production.yml` must be the one carrying the
  `relay` service, or `up -d relay` names a service that does not exist;
* the migration must have run, or every heartbeat write fails and
  `relay health` reports `relay_not_running` **about a relay that is running** —
  the one false answer this whole design exists to prevent, arriving through the
  back door of an unapplied migration.

Migrations run in the one-shot `ops` container, as `dotmac-platform admin
migrate`, before the application is replaced — the ordinary composed-migration
path, not a relay-specific act.

**What step 5 needs that does not exist yet.** As of the 2026-08-30 census,
`public.platform_outbox_events` holds ZERO rows on this host, so there is
nothing pending for the relay to settle. Step 6 therefore requires an operation
that EMITS a platform event first, and the emitting owners are Commercial
Agreements, Approvals, Licensing and Deployment Control. An agreement activation
is the chain this relay exists for, but it is also the longest path — it needs a
platform admin, an offer version, a published approval policy and a recorded
decision before `activate` can be called. An approvals decision is the shortest
real emitter.

Which operation produces the settlement is Michael's choice, because it is a
real state change on production rather than a test fixture. What must not happen
is inserting a row into `platform_outbox_events` by hand to satisfy the check:
that would verify the relay against a fact no owner emitted, which is a
rehearsal wearing a production verification's clothes.

### Why there is no container healthcheck on the relay

Accepted by Michael on 2026-09-04: *"`/health/ready`, heartbeat age and
settlement progress own health; a process-local healthcheck must not call a
wedged relay healthy."*

A probe against the relay container could only report that the process is
running — which is exactly the claim a WEDGED relay also satisfies: alive,
polling, claiming, settling nothing. A green checkmark there beside a red
readiness probe is the reassuring half of a contradiction.

### Rotating this password later

The record is deliberately OUTSIDE the rotation ceremony.
`execute_secret_rotation` covers the three roles on the shared `database`
record, whose candidate set is a closed six-field value with an exact-match
validator — a fourth password there would make a rotation refuse the candidate
it had just minted. Rotating the dispatcher password is therefore a manual
operator act today, following the same two steps 1 and 2 above with a CAS
update in place of a create. Extending the ceremony to a fourth database role
needs its own per-role two-direction TCP/SCRAM proof and is named follow-up
work.

## One-time host contract

The canonical production OpenBao locations are:

- licence signing key: `secret/dotmac/licensing/signing-key`, containing exactly
  `key_id` and `private_key_b64url`;
- production database roles:
  `secret/dotmac/vendor-control-plane/production/database`, containing exactly
  `admin_password`, `app_user_password`, and `platform_api_password`;
- kernel runtime secrets:
  `secret/dotmac/vendor-control-plane/production/runtime`, containing exactly
  `jwt_secret`, `session_hash_secret`, and `csrf_secret`;
- deploy SSH identity:
  `secret/dotmac/vendor-control-plane/production/deploy-ssh`, containing exactly
  `private_key_openssh`, `public_key_openssh`, and `username`;
- platform outbox relay dispatcher:
  `secret/dotmac/vendor-control-plane/production/relay-dispatcher`, containing
  exactly `dispatcher_password`.

Never paste their values into a command, ticket, log, or tracked file. Use the
checked-in `vendor_cp.production_secrets` operator service. Ordinary OpenBao
writes use KV v2 `cas=0`, so `seed` creates an absent record but never
overwrites an existing issuer key or password set. Incident rotation is a
separate typed operation with expected-version CAS; it cannot rotate the
signing or deploy records. It validates all four complete schemas before
materialization and atomically replaces each host-local file. Database
passwords are URL-safe because the composed runtime URLs hold them without
logging or transformation.

There is deliberately no persistent GHCR pull credential in OpenBao or on the
host. Each approved deployment pipes the same-repository, package-read
`GITHUB_TOKEN` over SSH stdin. The host logs in through a temporary Docker
configuration under `/run`, deploys the exact digest, logs out, and removes the
configuration on exit.

From an operator context that can authenticate to OpenBao, reach the named
host, and manage this repository's `production` environment, run the versioned
adapter from the exact `main` revision:

```bash
KNOWN_HOSTS=<approved-known-hosts-file>
PYTHONPATH=src python3 scripts/materialize_production_secrets.py seed
ssh -o "UserKnownHostsFile=$KNOWN_HOSTS" root@149.102.158.144 \
  "install -d /opt/dotmac/vendor-control-plane/{scripts,src/vendor_cp}"
rsync -azR -e "ssh -o UserKnownHostsFile=$KNOWN_HOSTS" \
  .env.production.example \
  scripts/materialize_production_secrets.py \
  src/vendor_cp/product_release_pins.py \
  src/vendor_cp/production_secrets.py \
  root@149.102.158.144:/opt/dotmac/vendor-control-plane/
PYTHONPATH=src python3 scripts/materialize_production_secrets.py push \
  --target root@149.102.158.144 \
  --target-dir /opt/dotmac/vendor-control-plane \
  --known-hosts "$KNOWN_HOSTS"
PYTHONPATH=src python3 scripts/materialize_production_secrets.py \
  sync-github-deploy-key \
  --repository michaelayoade/dotmac_platform_control_plane \
  --environment production
```

`seed` prints record paths only. `push` transfers a validated bundle only on SSH
stdin and excludes the deployment private key. `sync-github-deploy-key` passes
that held private key to `gh secret set` only on stdin. Install this exact
adapter and both versioned service modules on the target before `push`; never
re-create the contract with shell substitutions.

## Production credential incident rotation

The first-authorization window on 2026-09-01 was cancelled after a read-only
container inspection emitted the three database credentials plus JWT/session
material. It made no issuer, plan, approval, rollout, deployment, database or
OpenBao mutation. That window is never resumed. Rotation runs in a newly named
window and must complete before another authorization window opens.

Name the window before execution as
`platform-cp-secret-rotation-YYYY-MM-DDTHH:MM-HH:MMWAT`. Its authorized target
is fixed in code: `vendor-cp-prod`, `root@149.102.158.144`, deploy directory
`/opt/dotmac/vendor-control-plane`, Compose service `app`, database service
`db`, and roles `app_admin`, `app_user`, `platform_api`. The adapter accepts no
target, directory, service, role, command, image or revision override.

Preconditions, all mandatory:

1. the rotation PR is merged with required CI green, and the read-only
   `preflight-rotation` command has proved the exact running image and revision,
   an exact-one app-container label selection, `/health` liveness, and **the
   database-reaching oracle this image is permitted** — `http_readiness` where
   the route exists, or the `legacy_runtime_probe` for the one artifact bound in
   "The transitional readiness oracle" below. The oracle is selected from the
   image identity the command is already bound to; a caller cannot ask for the
   weaker one. This proof runs before an OpenBao identity is created, before any
   secret is read, and before the digest-bound adapter archive is installed;
2. `/etc/dotmac-host-id` is exactly `vendor-cp-prod`, the current application
   image reference contains `@sha256:...`, and its OCI revision label is a
   40-character commit;
3. Platform CP authorization remains frozen: no plan, approval or rollout
   writer is active during the window;
4. the operator holds a short-lived OpenBao identity that can read historical
   versions and expected-version update only the canonical database/runtime
   records; it cannot update the signing/deploy records;
5. the named host is reachable through the approved known-hosts file, the
   adapter can run as root there, and PostgreSQL local administration plus
   TCP/SCRAM authentication are available;
6. the operator accepts that JWT and session rotation invalidates every current
   API/browser session; CSRF stays byte-for-byte unchanged; and
7. no one runs `docker inspect` on container environment data. Identity is
   selected without Compose through the exact project, service,
   container-number and one-off Docker labels, then read only from the
   container image reference and OCI revision label. Zero or multiple matches
   refuse.

Create a private operator directory at mode `0700`. Keep it outside Git,
synchronized storage, tickets and reports. The receipt is names-only; the
custody file contains the old and candidate values and is mode `0600`. Run from
the exact merged repository revision:

```bash
KNOWN_HOSTS=<approved-known-hosts-file>
CUSTODY_DIR=<absolute-mode-0700-private-directory>
EXPECTED_IMAGE=<exact-current-name@sha256:digest>
EXPECTED_REVISION=<exact-current-40-character-oci-revision>
PYTHONPATH=src python3 scripts/materialize_production_secrets.py \
  preflight-rotation \
  --known-hosts "$KNOWN_HOSTS" \
  --expected-image "$EXPECTED_IMAGE" \
  --expected-revision "$EXPECTED_REVISION"
```

Only after that command passes, create the narrow short-lived OpenBao rotation
identity. Then install the exact adapter and run the resumable rotation:

```bash
PYTHONPATH=src python3 scripts/materialize_production_secrets.py \
  install-rotation-adapter \
  --known-hosts "$KNOWN_HOSTS" \
  --expected-image "$EXPECTED_IMAGE" \
  --expected-revision "$EXPECTED_REVISION"
PYTHONPATH=src python3 scripts/materialize_production_secrets.py \
  rotate-production \
  --known-hosts "$KNOWN_HOSTS" \
  --custody-file "$CUSTODY_DIR/platform-cp-rotation.custody.json" \
  --receipt-file "$CUSTODY_DIR/platform-cp-rotation.receipt.json" \
  --expected-image "$EXPECTED_IMAGE" \
  --expected-revision "$EXPECTED_REVISION"
```

The standalone preflight uses no Compose command and needs neither
`VENDOR_APP_IMAGE` nor the deliberately absent bootstrap declaration. It does
not install a file, instantiate an OpenBao client, create custody, or inspect
container environment data. `/health` remains liveness only. For an ordinary
image, a 200 there can never compensate for a missing or failing
`/health/ready`. The one legacy image instead runs the selected in-process
two-plane runtime probe; it cannot inherit that exception by tag, digest alone,
or operator choice.

Installation repeats the same preflight, then refuses a
missing/symlinked/foreign-owned/group-or-world-writable
ancestor under `/usr/local`, installs the archive root:root mode `0555`, and
verifies its SHA-256 before any payload is sent. The payload repeats that exact
digest and the adapter verifies it from inside its own archive before applying
anything. Rotation also refuses unless the running image and revision equal the
two operator-supplied immutable coordinates.

The first invocation generates one candidate set, writes protected custody,
then CAS-updates the database and runtime records. The receipt records
`prepared`, `openbao_database_written`, `openbao_committed`, then `proved`.
If any step fails, run the **identical command with the same two file paths**.
It reloads the same candidate; it never mints a replacement. A runtime-record
CAS conflict after the database-record CAS cannot reach the host: projection,
PostgreSQL and the app begin only after both record versions are committed.

On the host the adapter first repeats the exact liveness and database-reaching
oracle selected from the exact image and revision, before reading or writing
`.env` or database state. The legacy probe program is embedded in the
digest-bound adapter archive rather than read from the checkout. It then
proves all three protected prior PostgreSQL
credentials succeed and all three candidates fail over TCP/SCRAM. It likewise
proves the running app accepts the prior JWT/session material and refuses the
candidate. CSRF is not runtime material on this legacy artifact; its unchanged
custody and `.env` bytes prove preservation. Only then does it change all
three role verifiers in one PostgreSQL transaction over stdin, atomically patch
exactly five lines of the current `.env` while preserving every other byte,
mode and owner, and force-recreate only `app` on the expected image. The inverse
database/runtime proofs, the identical readiness oracle, preserved CSRF and
unchanged image/revision
must then hold. A mode-0600 transient host file holds the pre-operation
`mod_deploy.deployment_plans`/`rollouts` bytes long enough to prove they remain
byte-identical after replacing only pg_dump's matched generated
`\\restrict`/`\\unrestrict` nonce; it is never printed or hashed and is deleted
on success. The
names-only target receipt distinguishes a fresh proof from a historical replay
after a lost response. It never reads Docker environment metadata.

The database bootstrap credential and `VENDOR_APP_IMAGE` declaration are
deliberately absent from the established host. Identity selection and every
database/app observation use Docker labels plus filtered inspect or direct
`docker exec`; none parses Compose. Rotation has exactly one Compose command:
the app-only `up --no-deps --force-recreate --wait app` step. For that command
alone, the adapter supplies the expected immutable image and one fixed,
non-secret bootstrap parse placeholder in the Compose process environment.
Neither is written to `.env`, argv, custody, target state or either receipt;
the placeholder never enters a container. The adapter never targets `db` with
`up`, `create`, `run`, `restart` or `recreate`, and an inherited real bootstrap
value is overwritten rather than propagated.

A retry classifies exactly four aggregate states: all-prior; database candidate
with prior environment/app; database+environment candidate with prior app; or
all-candidate. Every mixed state is refused. The target receipt and protected
prestate bind the one operation, mutation adapter, image and revision across
process death. The one exact proof-adapter successor is closed in code and may
resume only from `app_recreated`; every earlier phase and every other digest is
refused. At `proved`, the target receipt retains the mutation adapter digest and
also persists the successor proof-adapter digest. A replay succeeds only when
that persisted proof digest names the currently executing adapter; it is never
inferred from whichever archive happens to be installed. The returned host
proof names the adapter that performed the final proof. The operator receipt
contains no value or value-derived hash; successful
coordinator proof removes the extra candidate custody file because OpenBao's
current/historical versions then hold the recovery boundary.

Rollback re-enables the exposed values and is therefore outage containment,
never routine recovery. Prefer rerunning the forward command. Only when the
new credentials caused an outage that cannot be rolled forward in the window:

```bash
PYTHONPATH=src python3 scripts/materialize_production_secrets.py \
  rollback-production-incident \
  --known-hosts "$KNOWN_HOSTS" \
  --receipt-file "$CUSTODY_DIR/platform-cp-rotation.receipt.json" \
  --confirm RESTORE-EXPOSED-MATERIAL-FOR-OUTAGE-CONTAINMENT
```

Rollback loads the exact prior/candidate KV versions named by the receipt,
restores all three database roles in one transaction, rematerializes the old
runtime values, and recreates the same app image. Authorization remains frozen
and forward rotation resumes immediately. Do not destroy prior KV versions
until the `proved` receipt has been reviewed. A later controlled recreation of
the database container is a separate change that removes the no-longer-valid
initial credential bytes from its creation metadata; PostgreSQL authentication
does not require that recreation.

After the `proved` receipt is reviewed (and after any incident-only rollback),
retire the single-use surface. Retirement first re-verifies the exact archive
digest, owner, mode and safe ancestry, then removes only its fixed path:

```bash
PYTHONPATH=src python3 scripts/materialize_production_secrets.py \
  retire-rotation-adapter --known-hosts "$KNOWN_HOSTS"
```

Prepare the GitHub `production` environment with:

- variable `VENDOR_PRODUCTION_HOST=149.102.158.144`;
- variable `VENDOR_PRODUCTION_USER`;
- variable `VENDOR_PRODUCTION_DEPLOY_DIR=/opt/dotmac/vendor-control-plane`;
- secret `VENDOR_PRODUCTION_SSH_KEY`;
- secret `VENDOR_PRODUCTION_KNOWN_HOSTS`;
- required reviewers enabled.

Verify the required reviewer in GitHub's live environment settings before any
dispatch. The first production dispatch on 2026-08-17 was held at that gate and
released only after the connected owner approved the exact main SHA, immutable
digest, and named target. A protected-branch policy alone is insufficient.

After the signing key has been held at its canonical host path, transfer only
the versioned bootstrap script, nginx files, and environment example to a
temporary directory on the named server, then run:

```bash
CERTBOT_EMAIL=<operator-email> bash scripts/bootstrap_production_host.sh
```

`CERTBOT_EMAIL` is required only when the host has no registered Certbot
account. A host with an existing account reuses that account rather than
duplicating its contact declaration; bootstrap still refuses to register an
account without a contact. The production host currently carries the retained
Marketing certificate and its registered Certbot account, so the Vendor
certificate uses that existing account.

The first run creates `.env` from `.env.production.example` and intentionally
stops. The checked-in materializer owns filling every secret field; inspect the
result without printing its values. The `/etc/dotmac-host-id` marker is written
atomically only after the signing key, certificate hostname and lifetime,
final nginx configuration, and populated host environment are all present. A
failed partial bootstrap therefore cannot authorize a deployment. Keep
`VENDOR_PRODUCT_RELEASE_PINS_JSON={}` for the first healthy boot.

## First release

After this change is merged and its required CI is green, dispatch `Build
immutable production image` on `main`. Copy only the emitted `sha256:...` digest
into `Deploy immutable image to production`, enter target
`vendor-cp-prod`, and approve the protected environment after confirming the
host and digest.

Create the initial platform admin through the kernel-owned session boundary;
the password is prompted and never accepted on argv:

```bash
cd /opt/dotmac/vendor-control-plane
docker compose --env-file .env -f docker-compose.production.yml \
  --profile ops run --rm --no-deps ops \
  dotmac-platform admin create <operator-email> --password-stdin
```

The password arrives on **stdin**, never as the value of a flag: `/proc`
exposes another process's command line for as long as it runs, and a
registration token leaked into a transcript on this fleet exactly that way.
`--password-file` takes a path this host already holds if you would rather not
pipe it.

The `cd` above is the Compose project directory, which is where the compose
file and `.env` live — not an import root. Nothing in the image resolves code
relative to it.

## Adopt the current Sub release evidence

The current production evidence to ingest is:

- product: `dotmac-sub`;
- version: `7.187.1`;
- source revision: `121e1592db795d339c1bc6279277797891d41064`;
- production release revision: `4489ca1712f3c263d914f2af0ebfcf044aa70605`;
- OCI digest: `sha256:27b5324e765add48214b3668d39bb19557acbfac4c8a7edd98a4fb22b6e0c19a`;
- product-manifest digest:
  `sha256:e6e8ac94cf4d7840c4d61408add9727b26d60319c2d34fd61d04db8b2ced0f66`;
- producing build run: `32002740276`;
- successful production deploy run: `32009246911`.

Download the exact canonical manifest artifact from that run. Do not recreate
JSON from remembered capability codes. Verify its digest before mounting it
read-only into a one-off `ops` container and invoke
`dotmac-platform release record` with the identities above. Only after
ingestion succeeds, use the versioned operator seam rather than editing the
secret-bearing file:

```bash
PYTHONPATH=src python3 scripts/materialize_production_secrets.py \
  pin-product-release \
  --env-file .env \
  --product-code dotmac-sub \
  --artifact-digest <exact-published-OCI-digest> \
  --product-manifest-digest <exact-canonical-manifest-digest>
```

Then redeploy the same approved image digest so application boot consumes the
new pin. The command prints only the product code and whether a change was
needed; it never prints the `.env` file or any held value.

That earns Release Catalog's first real cutover only after the old Vendor
artifact writer is proven retired and the running application resolves the
held document through this exact pin. Entitlement Allocation is already the
greenfield production authority under `v014`; this release evidence supplies
its product-scoped catalogue input rather than creating another writer.

## Rollback

Redeploy the previous known-good application digest. Schema rollback is not an
automatic operation: forward-fix by default. If a migration makes that
impossible, stop the app and restore the pre-migration custom-format dump into a
new database/volume before changing traffic. Never silently run Alembic down or
delete the current production volume.

## The transitional readiness oracle — amendment, 2026-09-02

The rotation preflight requires a database-reaching oracle before it will touch
a credential. The deployed image does not serve `/health/ready` — the route is
absent from its source entirely, not merely failing — so the gate refused with
exit 26, correctly. Deploying an image that HAS the route is the cutover, and
the cutover is what this rotation must precede. That is a real circularity and
it is resolved by observing that the thing the route would have proved is
already inside the image; it simply is not reachable over HTTP.

**Two named variants, and which one an image is permitted is a fact about the
image rather than a choice the operator makes.**

`http_readiness` is the required form. When the readiness route exists it is the
only admissible oracle, and a 404 or a non-200 is a refusal.

`legacy_runtime_probe` is permitted for exactly one artifact:

```
image     ghcr.io/michaelayoade/dotmac_vendor_control_plane@sha256:45715e425dc248d85fe374fa5d347087328a445cf7ead1f8abc29f05f0117b0d
revision  af9fcf6d3fbd259fbef6b589d37b39d548f7ba8e
```

Both halves are part of the permission. A different digest, or a different
revision at the same digest, gets `http_readiness` or gets refused; there is no
third outcome and no widening. `select_readiness_oracle` is the only producer,
and `LegacyRuntimeProbeOracle` carries a witness only that function holds, so
the exception is inexpressible for any other image rather than merely
discouraged for one. If the legacy image ever DOES serve the route, the premise
of the exception has failed and the program refuses with exit 28.

The probe loads the deployed application's own production settings and database
runtime in-process and queries **both planes**, then hands the same runtime
deliberately invalid material and requires it to REFUSE. `RotationRuntimeOracleProof`
cannot be constructed unless both halves held, on both planes: a probe observed
only succeeding cannot distinguish "the runtime reached the database" from "the
check does not check". It reports role identity and success only — never a row,
a DSN, a credential or a connection string.

`/health` remains HTTP-process liveness, independently confirmed, and is never a
degraded readiness check nor a substitute for either variant.

### Retirement — a step, not a note

**Owner: the Platform CP cutover lane. Step in the cutover checklist, not a
follow-up.** The change that deploys the readiness-capable image is the change
that deletes `LegacyRuntimeProbeOracle`, `rotation_runtime_oracle_program`,
`probe_rotation_runtime`, `RotationRuntimeOracleProof`, exit 28 and this
section, leaving `http_readiness` as the only oracle. The cutover is not
complete while the variant still exists. `/health/ready` returning 200 is an
independent cutover postcondition and cannot retroactively prove any earlier
rotation.

### The five-step read-only procedure, proved 2026-09-02 before any window

1. **TCP/SCRAM, both directions.** The container's own material connects; the
   same runtime with deliberately invalid material is refused — `OperationalError`
   on both planes.
2. **The deployed application's real settings and database runtime**, loaded
   in-process inside the running container.
3. **A read-only query on both planes**, reporting identity only:
   application plane → `app_user`, platform plane → `platform_api`, both on
   `vendor_control_plane`. Those are the two roles the descriptor declares for
   the two planes, so the probe also observes the live plane separation.
4. **Deliberate invalid material is refused** — the half that makes the probe
   evidence rather than decoration.
5. **`/health` → 200**, confirmed independently as HTTP-process liveness.

### JWT and session canaries are producible on this image

Measured rather than assumed, so these two secrets stay IN scope instead of
being deferred. `dotmac_kernel.security` in the deployed image exposes
`issue_access_token`, `decode_access_token` and `hash_token`, none of which
writes to the database. Observed: a canary is created and accepted; a tampered
signature is rejected; the canary is rejected under a different secret and a
fresh canary is accepted under it; and the session hash is deterministic and
changes with its secret. The in-process secret swap used to prove that touched
only the probe process's own settings object and was restored.

If that had not held, the rule stands for the next occasion: **do not rotate a
secret whose postcondition you cannot prove.** Exclude it and schedule it
separately rather than recording invalidation as assumed.

### Refusals name themselves

The preflight program refuses for nine distinct reasons and says which in its
exit status. That status is now propagated with a declared meaning, alongside a
sanitized tail of stderr:

| exit | meaning |
| --- | --- |
| 20 | a docker command on the target failed |
| 21 | `/etc/dotmac-host-id` is not the expected target host |
| 22 | the app service did not select exactly one container |
| 23 | the running image or its OCI revision label is not the expected one |
| 24 | the application did not answer on the loopback port |
| 25 | `/health` did not return 200 — the HTTP process is not live |
| 26 | `/health/ready` returned 404 — this image carries no readiness route |
| 27 | `/health/ready` did not return 200 — database readiness failed |
| 28 | this image serves `/health/ready`, so the legacy probe is not permitted |

Previously all nine surfaced as `production rotation command failed`, and the
only way to learn which had fired was to re-run the remote program by hand with
stderr visible — under time pressure, on a credential rotation. An authorization
failure an operator cannot diagnose is one they will misdiagnose.

Stderr is treated as hostile free-form text from a command this module does not
own: credentials inside URLs, assignments to secret-shaped names, and bare
high-entropy runs are redacted before anything is surfaced, and the result is
capped. The redaction is deliberately over-broad — losing a long identifier from
a diagnostic costs a reader some context; leaking one costs a rotation.

### Diagnostic deviations recorded

These read-only observations were taken outside the originally enumerated
preflight list and are recorded here rather than treated as covered by it:
the container healthcheck definition and health state, the published loopback
port, and loopback `GET /health` and `GET /health/ready`. Future preflight lists
enumerate them.
