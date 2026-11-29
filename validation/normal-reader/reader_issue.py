"""One CP reader issuance, with injected effects; source preparation is not authority.

No GitHub/SSH client lives here. Token material reaches only the fixed status probe and injected direct
secret-delivery sink. The orchestrator retains no token value in its result.
"""

import time

USER = "cp-bundle-reader"
NAME = "cp-normal-bundle-20261129-r1"
SCOPE = "read:package"


class Stopped(Exception):
    pass


def issue(io, journal, core):
    """One mint; bind before delivery; first provable cleanup on failure only."""
    baseline = binding = value = None
    mint_started = False
    started = int(time.time())
    try:
        io.require_admission()  # live packet, exact env/canary/main/source, no secret yet
        baseline = io.metadata(USER)
        io.require_ready(baseline)
        if io.status(None) not in (401, 403, 404) or io.status("0" * 40) not in (
            401,
            403,
            404,
        ):
            raise Stopped("negative_controls")
        if io.metadata(USER) != baseline:
            raise Stopped("premint_drift")
        journal.write(
            "before_mint",
            started=started,
            token_name=NAME,
            scope=SCOPE,
            baseline=baseline,
        )
        mint_started = True
        value = core["token_value"](io.mint(USER, NAME, SCOPE))
        after = io.metadata(USER)
        binding = core["identify_token"](
            baseline, after, USER, NAME, SCOPE, "reader", started
        )
        io.validate_binding(binding)
        io.require_ready(after, zero_tokens=False)
        journal.write("token_bound", binding=binding)
        if io.status(value) != 200:
            raise Stopped("positive_control")
        journal.write("positive_read_200")
        io.deliver(value)  # fixed GitHub environment secret via protected stream/stdin
        io.verify_delivery(binding)
        if io.metadata(USER) != after:
            raise Stopped("post_delivery_registry_drift")
        journal.write("reader_delivered", binding=binding, rotate_by_days=90)
        return {"status": "ISSUED", "binding": binding, "rotate_by_days": 90}
    except BaseException:
        if mint_started:
            cleanup_failed = False
            # The two containment paths are independent: sink deletion failure
            # must not suppress revocation, or vice versa.
            try:
                io.remove_delivery_if_owned()
            except BaseException:
                cleanup_failed = True
            try:
                if binding is None:
                    binding = core["identify_token"](
                        baseline,
                        io.metadata(USER),
                        USER,
                        NAME,
                        SCOPE,
                        "reader",
                        started,
                    )
                io.validate_binding(binding)
                try:
                    journal.write("before_failure_cleanup", binding=binding)
                except BaseException:
                    cleanup_failed = True
                # Execution owner must record exclusive durable revocation intent,
                # never retry an ambiguous DELETE, and prove committed absence.
                io.revoke_once(binding)
                if io.metadata(USER) != baseline:
                    raise Stopped("cleanup_not_restored")
                if value is not None and io.status(value) != 401:
                    raise Stopped("cleanup_not_401")
                # A partial/uncertain delivery may have set the new secret even if
                # deliver raised before returning. Remove only this attempt's sink.
                journal.write(
                    "failure_contained",
                    binding=binding,
                    same_token_401=value is not None,
                )
            except BaseException:
                cleanup_failed = True
            if cleanup_failed:
                raise Stopped("cleanup_uncertain_reconcile_no_retry") from None
        raise Stopped("issuance_stopped_no_retry") from None
    finally:
        value = None
