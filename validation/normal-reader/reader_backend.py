"""Bounded operator reader adapter; source preparation conveys no live authority.

All core namespaces and effects are supplied by the separately gated launcher.
No candidate source, credential store, registry client or module loader lives here.
"""

import time
from datetime import datetime, timezone

CUTOFF = datetime(2026, 12, 6, tzinfo=timezone.utc).timestamp()

USER = "cp-bundle-reader"
TOKEN_NAME = "cp-normal-bundle-20261129-r1"
SCOPE = "read:package"


class Refused(Exception):
    """Only fixed, nonsecret adapter refusal codes may be raised here."""


def make_reader_backend(
    cfg, host_gate, runtime, audit, sql, orchestrator, request, acquire
):
    """Adapt already verified core namespaces and narrowly injected effects."""
    if cfg.get("cp_require_restricted") is not False:
        raise Refused("reader_configuration")

    class ReaderBackend(host_gate["Backend"]):
        def __init__(self):
            super().__init__(cfg, runtime, audit, {}, sql)
            self.orchestrator = orchestrator
            self.mint_attempted = False

        def create_user(self, *args, **kwargs):
            raise Refused("reader_principal_mutation_forbidden")

        def request(self, kind, value, **kwargs):
            if kind != "reader_get" or kwargs:
                raise Refused("reader_api_mutation_forbidden")
            result = request(kind, value)
            if (
                type(result) is not dict
                or set(result) != {"status"}
                or type(result["status"]) is not int
                or not 100 <= result["status"] <= 599
            ):
                raise Refused("reader_http_shape")
            return result

        def acquire(self, value):
            # The injected owner verifies all fourteen pinned artifacts and
            # returns a nonsecret attestation; no arbitrary result is journaled.
            return acquire(value)

        def require_reader_ready(self, meta, *, zero_tokens=True):
            if type(meta) is not dict or type(meta.get("tokens")) is not list:
                raise Refused("reader_metadata_shape")
            if zero_tokens and meta["tokens"] != []:
                raise Refused("reader_tokens_not_zero")
            if any(
                meta.get(key) != []
                for key in (
                    "public_keys",
                    "gpg_keys",
                    "owned_repos",
                    "collaborations",
                    "access_rows",
                )
            ):
                raise Refused("reader_direct_grants_or_keys")
            self.require_cp_identity(meta, 10)
            if meta["users"][0].get("is_restricted") is not False:
                raise Refused("reader_restricted_flag")
            self.require_cp_team(meta, 6, member_count=1)
            units = meta["teams"][0]["units"]
            kinds = [u["type"] for u in units]
            if any(type(kind) is not int or kind <= 0 for kind in kinds) or len(
                kinds
            ) != len(set(kinds)):
                raise Refused("reader_duplicate_or_invalid_unit")
            orgs = meta.get("org_memberships")
            if (
                type(orgs) is not list
                or len(orgs) != 1
                or type(orgs[0]) is not dict
                or "is_owner" not in orgs[0]
                or (
                    orgs[0]["is_owner"] is not None and orgs[0]["is_owner"] is not False
                )
            ):
                raise Refused("reader_org_owner_flag")
            # JSON null means the optional column is unavailable/unknown; it
            # is never interpreted as False. Non-owner authority is established
            # by exact sole team6/read-role membership and the core no-Owners
            # audit, together with the fixed identity and grant checks above.
            # Core readiness checks intentionally expect zero tokens. Validate
            # the actual token set separately above; normalize only this audit.
            self.require_cp_ready({**meta, "tokens": []}, 6, 10)

        def mint(self, username, name, scope):
            if (username, name, scope) != (USER, TOKEN_NAME, SCOPE):
                raise Refused("reader_mint_scope")
            if self.mint_attempted:
                raise Refused("reader_remint_forbidden")
            self.mint_attempted = True
            self.check_container("forgejo")
            if time.time() >= CUTOFF:
                raise Refused("packet_expired")
            return self.runtime["docker"](
                [
                    "exec",
                    "-u",
                    "git",
                    self.cfg["forgejo_container_id"],
                    "forgejo",
                    "admin",
                    "user",
                    "generate-access-token",
                    "--username",
                    USER,
                    "--token-name",
                    TOKEN_NAME,
                    "--scopes",
                    SCOPE,
                    "--raw",
                ],
                sensitive=True,
            )

    return ReaderBackend()
