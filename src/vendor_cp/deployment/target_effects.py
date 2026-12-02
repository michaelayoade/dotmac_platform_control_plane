"""Thin target-side exposure effects factory (E6, scope (a)).

Gate 2 a2 executes ON the target (Michael's Q2 ruling): Foundation and these
bindings run on the host being mutated, the controller only launches. The
exposure effects the Executor needs are therefore Foundation's OWN
`ComposeHostExposureEffects`, constructed exactly as the in-package
`compose-host` provider constructs them (the same local subprocess runner), and
nothing else.

The deploy effects are NOT built here any more. They are built from the dispatch
materials the bindings fetch and verify themselves, through 5a's
`deploy_unit_effects` (`target_providers.build_effects_from_materials`): the
`params.env` digest, the planned image and the legacy-file policy come from the
signed plan, never from a file, an environment variable or an observation. That
closes AB-7 (5a's checker was previously unwired).

What this module deliberately is not:

* not a second deployment engine: no host effect is implemented here, so none
  can drift from Foundation's;
* not an SSH effects option: the CP-owned remote option was rejected, and no
  runner here reaches another machine;
* not a relaxation of `require_build_effects`: Foundation's refusal for any
  other placement is untouched.

Foundation is not a dependency of this assembly (pyproject), so every import is
lazy and a missing install refuses with the sanitized, typed refusal.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from vendor_cp.deployment.target_refusals import (
    FoundationBindingsUnavailable,
    TargetRefusal,
)

__all__ = ["build_target_exposure_effects"]


def _foundation_missing() -> FoundationBindingsUnavailable:
    return FoundationBindingsUnavailable(
        "dotmac-deployment-foundation is not installed in this environment; "
        "target-side effects cannot be composed",
        code=TargetRefusal.FOUNDATION_MISSING,
    )


def build_target_exposure_effects(spec: Any, deploy_dir: Path | str) -> Any:
    """Foundation's `ComposeHostExposureEffects` over its local runner.

    `_default_runner` is Foundation's own local subprocess runner; its CLI
    imports it by this name for the same construction, and Foundation exposes
    no public alias. A rename refuses here rather than substituting a runner.
    """
    try:
        from dotmac_deployment_foundation.providers.compose_host import (
            _default_runner,
        )
        from dotmac_deployment_foundation.providers.exposure_host import (
            ComposeHostExposureEffects,
        )
    except ImportError:
        raise _foundation_missing() from None
    return ComposeHostExposureEffects(
        spec, deploy_dir=Path(deploy_dir), runner=_default_runner
    )
