"""Offline acceptance of primary trial records. Does not authorize execution."""
import math
from decision_replay import validate_success, validate_seal

def require(ok, message):
    if not ok:
        raise ValueError(message)

def validate_deadline(attempt):
    e = attempt["execution"]
    require(e["failure_class"] == "F3b", "execution failure class")
    require(e["timeout_reason"] == "shared_handshake_deadline", "timeout reason")
    require(e["attempt"] == attempt["attempt"] and e["seed"] == attempt["seed"],
            "execution identity")
    budget = e["process_timeout_seconds"]
    elapsed = e["handshake_attempt_elapsed_seconds"]
    require(all(type(v) in (int, float) and math.isfinite(v) and v > 0
                for v in (budget, elapsed, e["deadline_monotonic"])), "deadline values")
    require(elapsed >= budget, "premature deadline")
    flags = [e["client_timed_out"], e["server_timed_out"]]
    require(all(type(v) is bool for v in flags) and any(flags), "timeout flags")
    for role, timed_out in zip(("client", "server"), flags):
        endpoint = attempt[role]
        rc = e[role + "_returncode"]
        require(type(rc) is int and endpoint["_process_returncode"] == rc,
                "process return code")
        require((endpoint.get("_timeout") is True) == timed_out, "endpoint timeout contradiction")
        if timed_out:
            require(rc != 0 and endpoint.get("_timeout") is True and
                    endpoint["status"] == "FAIL", "timed-out endpoint")
            require(not any(key in endpoint for key in ("handshake_duration_ns", "cpu_time_ns", "tcp_segs_in", "tcp_segs_out", "bio_read", "bio_written")), "fabricated timeout measurements")
    require(attempt["server"].get("_early_decision_received") is True,
            "missing early decision evidence")


def validate_scheduled_decision(attempt, row):
    sealed = validate_seal(attempt["server"])
    require(sealed["selected_config"] == row["predicted"], "prediction mismatch")
    require(sealed["callback_result"] == 1 and not sealed["failed"], "decision rejected")
    require(sealed["policy"] == 0 and sealed["migration"] == 0, "sealed policy")
    require(sealed["mode"] == ("B1a","B1b","B1c","B2","B3").index(row["mode"]), "sealed mode")
    require(sealed["loss_probability"] == row["loss"], "sealed loss")
    return sealed


def accept_trial(records, row, rc, used_seeds, *, reserved_retry_seed=None):
    require(rc in (0, 1), "critical controller return code")
    require(len(records) in (2, 3), "unexpected record count")
    manifest, *attempts = records
    require(manifest.get("record_type") == "run_manifest", "missing manifest")
    require(manifest.get("dataset_class") == "confirmatory_primary", "dataset class")
    for key in ("mode", "policy", "migration", "rtt_ms"):
        require(manifest[key] == row[key], "manifest " + key)
    require(manifest["loss_probability"] == row["loss"], "manifest loss")
    require(manifest["n_segments"] == [4, 5, 5], "segment counts")
    require(manifest["test_fault"] is None, "test fault")
    if reserved_retry_seed is not None:
        require(type(reserved_retry_seed) is int and 0 <= reserved_retry_seed < 2**63,
                "reserved retry range")
        require(reserved_retry_seed != row["attempt_seed"] and reserved_retry_seed not in used_seeds,
                "reserved retry collision")
        require(type(manifest.get("reserved_retry_seed")) is int and
                manifest["reserved_retry_seed"] == reserved_retry_seed, "manifest retry reservation")
    else:
        require(manifest.get("reserved_retry_seed") is None and len(attempts) == 1,
                "missing external retry reservation")
    pending = set()
    for i, attempt in enumerate(attempts, 1):
        require(attempt["dataset_class"] == "confirmatory_primary", "attempt class")
        require(attempt["trial_context"] == row, "trial context")
        require(attempt["trial_id"] == str(row["trial_id"]), "trial id")
        require(attempt["is_warmup"] == row["is_warmup"], "warmup")
        require(attempt["attempt"] == i, "attempt order")
        require(attempt["fault_injection"] is False, "fault injection")
        seed = attempt["seed"]
        require(type(seed) is int and 0 <= seed < 2**63, "seed range")
        require(seed not in used_seeds and seed not in pending, "seed collision")
        if i == 1:
            require(seed == row["attempt_seed"], "initial seed")
        else:
            require(seed == reserved_retry_seed, "reserved retry seed mismatch")
        validate_scheduled_decision(attempt, row)
        pending.add(seed)
        if i < len(attempts):
            require(attempt["attempt_status"] == "INVALID" and
                    attempt["failure_class"] == "F7", "invalid retry")
            require(bool(attempt["measurement_errors"]), "missing F7 measurement errors")
    final = attempts[-1]
    if rc == 0:
        require(final["attempt_status"] == "PASS" and
                final["failure_class"] is None and
                not final["measurement_errors"], "success classification")
        validate_success(final, require_seal=True)
    else:
        require(final["attempt_status"] == "FAIL" and
                final["failure_class"] in ("F3a", "F3b"), "unexpected failure")
        if final["failure_class"] == "F3b":
            validate_deadline(final)
        if final["failure_class"] == "F3a":
            require(not final["measurement_errors"], "invalid measurements")
    used_seeds.update(pending)
    return final["attempt_status"]
