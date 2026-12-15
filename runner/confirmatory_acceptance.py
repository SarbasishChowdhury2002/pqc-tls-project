"""Offline acceptance of primary trial records. Does not authorize execution."""
from decision_replay import validate_success, validate_seal

def require(ok, message):
    if not ok:
        raise ValueError(message)

def accept_trial(records, row, rc, used_seeds):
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
        pending.add(seed)
        if i < len(attempts):
            require(attempt["attempt_status"] == "INVALID" and
                    attempt["failure_class"] == "F7", "invalid retry")
            # Missing decision evidence is not silently accepted as RA1 complete.
            validate_seal(attempt["server"])
    final = attempts[-1]
    if rc == 0:
        require(final["attempt_status"] == "PASS" and
                final["failure_class"] is None and
                not final["measurement_errors"], "success classification")
        validate_success(final, require_seal=True)
    else:
        require(final["attempt_status"] == "FAIL" and
                final["failure_class"] in ("F3a", "F3b"), "unexpected failure")
        if final["failure_class"] == "F3a":
            require(not final["measurement_errors"], "invalid measurements")
    sealed = validate_seal(final["server"])
    require(sealed["selected_config"] == row["predicted"], "prediction mismatch")
    require(sealed["callback_result"] == 1 and not sealed["failed"], "decision rejected")
    require(sealed["policy"] == 0 and sealed["migration"] == 0, "sealed policy")
    require(sealed["mode"] == ("B1a","B1b","B1c","B2","B3").index(row["mode"]), "sealed mode")
    require(sealed["loss_probability"] == row["loss"], "sealed loss")
    used_seeds.update(pending)
    return final["attempt_status"]
