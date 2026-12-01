"""Pure `deploy_target_api` declaration, without route bindings.

The target API (`vendor_cp.deployment.target_api`) is its own surface, owner of its
own audit vocabulary: it moved out of the frozen `deploy_agent` package, where 5b
parked its one action "until lane 5a composes the M4 profile" (REVIEW-WP6-R0 F1,
Michael's Q-R0-1). Declaring it here means every process, web or not, knows the
action whether or not a profile mounts the routes.
"""

from __future__ import annotations

from dotmac_kernel.features import FeatureManifest

declaration = FeatureManifest(
    name="deploy_target_api",
    core=True,
    enabled_by_default=True,
    audit_actions=("vendor.deploy_target_api.observation_principal_mismatch",),
)
