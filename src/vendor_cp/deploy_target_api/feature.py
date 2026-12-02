"""The `deploy_target_api` manifest: the ONE target-signed router.

Authentication is the router's own (a signed request from an enrolled target
credential, `target_api.auth`), not a platform-admin session; that is why this is
a separate surface that only the M4 v2 profile inventories. Every other profile
withholds it, so the router is mounted nowhere else.
"""

from __future__ import annotations

from dataclasses import replace

from vendor_cp.deploy_target_api.declaration import declaration
from vendor_cp.deployment.target_api.runtime import router

feature = replace(declaration, routers=[router])
