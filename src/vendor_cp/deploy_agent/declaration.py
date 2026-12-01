"""Pure deploy_agent feature declaration, without route bindings."""

from __future__ import annotations

from dotmac_kernel.features import FeatureManifest

declaration = FeatureManifest(
    name="deploy_agent",
    core=True,
    enabled_by_default=True,
    audit_actions=(
        "vendor.deploy_agent.recorded",
        # The target API (lane 5b) has no manifest of its own: composing one
        # would change the product manifest. Its one audit action is declared
        # here until lane 5a composes the M4 profile.
        "vendor.deploy_target_api.observation_principal_mismatch",
    ),
)
