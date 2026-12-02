"""The ONE target API: consumption (DESIGN-rev3 section 2.6.1) and, in lane 5c, lease.

Router `/platform/deploy/target/v1`, called by the deploy agent and by the CP
bindings running on a target. The server is written over an abstract
authenticated principal (`auth.TargetPrincipal`), so a later launcher client
only needs a principal to be enrolled, not a new endpoint.

`production.py` fills the ports over Deployment Control's stored rows and public
functions (AB12-S); `vendor_cp.deployment.target_api_composition` decides at
startup which parts can honestly serve and composes only those, the rest being a
closed `503 *_not_configured`. The router is mounted by ONE surface,
`vendor_cp.deploy_target_api`, which only the M4 v2 profile publishes; every other
profile withholds it.
"""
