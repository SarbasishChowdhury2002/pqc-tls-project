"""Offline acceptance of primary trial records. Does not authorize execution."""
import math
import hashlib
import re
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
            require(not any(key in endpoint for key in ("handshake_duration_ns", "cpu_time_ns", "cpu_duration_ns", "tcp_info_valid", "tcp_segs_in", "tcp_segs_out", "bio_read", "bio_written", "bio_read_bytes", "bio_written_bytes")), "fabricated timeout measurements")
    require(attempt["server"].get("_early_decision_received") is True,
            "missing early decision evidence")


def validate_scheduled_decision(attempt, row):
    sealed = validate_seal(attempt["server"])
    require(sealed["selected_config"] == row["predicted"], "prediction mismatch")
    require(sealed["callback_result"] == 1 and not sealed["failed"], "decision rejected")
    require(sealed["policy"] == 0 and sealed["migration"] == 0, "sealed policy")
    require(sealed["mode"] == ("B1a","B1b","B1c","B2","B3").index(row["mode"]), "sealed mode")
    require(sealed["loss_probability"] == row["loss"], "sealed loss")
    require(sealed["n_segments"] == [4, 5, 5], "sealed segment counts")
    for field in ("supported", "immediate_raw", "immediate", "valid"):
        require(type(sealed[field]) is int and sealed[field] == 7,
                "sealed primary mask: " + field)
    for field in ("test_unavailable_mask", "alternative_count",
                  "alternative_exhausted", "failure_alert"):
        require(type(sealed[field]) is int and sealed[field] == 0,
                "sealed primary field: " + field)
    require(sealed["alternative_events"] == [], "sealed alternative events")
    return sealed



def validate_network(attempt, row):
    """Reconstruct recorded netem settings and counters independently."""
    e = attempt["execution"]
    require(type(e["seed"]) is int and e["seed"] == attempt["seed"] and
            type(e["attempt"]) is int and e["attempt"] == attempt["attempt"],
            "network execution identity")
    seeds = []
    for direction in ("client", "server"):
        payload = b"pqc-tls-netem-v1\0" + str(attempt["seed"]).encode() + b"\0" + (direction + "-egress").encode()
        seeds.append(int.from_bytes(hashlib.sha256(payload).digest()[:8], "big") or 1)
    if seeds[0] == seeds[1]:
        seeds[1] = (seeds[1] + 1) % (2**64) or 1
    for role, seed in zip(("client", "server"), seeds):
        prefix = "netem_" + role
        key = prefix + "_seed"
        require(type(e[key]) is int and e[key] == seed and
                type(attempt[key]) is int and attempt[key] == seed, "directional seed")
        key = prefix + "_qdisc_readback"
        line = e[key]
        require(line == attempt[key], "qdisc copy mismatch")
        match = re.fullmatch(r"qdisc netem [0-9a-f]+: root(?: refcnt \d+)? limit 1000 delay ([\d.]+)ms(?: loss (?:random )?([\d.]+)%)? seed (\d+)", line)
        require(match is not None, "unexpected qdisc configuration")
        delay, loss, actual_seed = match.groups()
        require(float(delay) == row["rtt_ms"] / 2 and
                math.isclose(float(loss or 0), row["loss"] * 100, abs_tol=0.0001) and
                int(actual_seed) == seed, "qdisc configuration mismatch")
        key = prefix + "_stats"
        require(key + "_error" not in e and key + "_parse_error" not in e,
                "network counter collection error")
        raw = e[key + "_raw"]
        sent = re.findall(r"\bSent\s+(\d+)\s+bytes\s+(\d+)\s+pkt\b", raw)
        drops = re.findall(r"\bdropped\s+(\d+)\b", raw)
        limits = re.findall(r"\boverlimits\s+(\d+)\b", raw)
        require(len(sent) == len(drops) == len(limits) == 1, "ambiguous raw counters")
        expected = dict(sent_bytes=int(sent[0][0]), sent_packets=int(sent[0][1]),
                        dropped_packets=int(drops[0]), overlimits=int(limits[0]))
        require(e[key] == expected and all(type(v) is int for v in e[key].values()),
                "raw counter mismatch")
        require(row["loss"] != 0 or expected["dropped_packets"] == 0, "zero loss drops")
    return tuple(seeds)


def validate_failure_class(attempt):
    """Independently reconstruct endpoint instrumentation and outcome precedence."""
    errors = []
    for role in ("client", "server"):
        obj = attempt[role]
        require(isinstance(obj, dict), "missing endpoint")
        for key, minimum in (("handshake_duration_ns", 1), ("cpu_duration_ns", 0)):
            v = obj.get(key)
            if type(v) is not int or v < minimum:
                errors.append(f"{role}_{key.removesuffix('_ns')}_invalid")
        if obj.get("tcp_info_valid") is not True:
            errors.append(f"{role}_tcp_info_unavailable")
        for key in ("tcp_segs_in", "tcp_segs_out", "bio_read_bytes", "bio_written_bytes"):
            v = obj.get(key)
            if type(v) is not int or v < 0:
                errors.append(f"{role}_{key}_invalid")
        for direction in ("read", "written"):
            v = obj.get(f"bio_{direction}_bytes")
            if type(v) is int and v <= 0:
                errors.append(f"{role}_bio_{direction}_empty")
    require(attempt["measurement_errors"] == errors, "measurement error reconstruction mismatch")
    c, s, e = attempt["client"], attempt["server"], attempt["execution"]
    both_pass = c.get("status") == s.get("status") == "PASS"
    tls_ok = both_pass and s.get("group_verified") == 1 and c.get("group") == s.get("group")
    require(not (e.get("failure_class") in ("F2", "F6", "HARNESS_ERROR") or
                 (s.get("ssl_result") == 1 and s.get("group_verified") != 1) or
                 (both_pass and c.get("group") != s.get("group"))), "critical failure contradiction")
    failure = attempt["failure_class"]
    if failure == "F3b":
        validate_deadline(attempt)
    elif failure == "F7":
        require(bool(errors) and e.get("failure_class") in (None, "F7"), "F7 classification")
        require(attempt["attempt_status"] == "INVALID", "F7 status")
    elif failure == "F3a":
        require(not errors and not tls_ok and e.get("failure_class") in (None, "F3a"), "F3a classification")
        require(c.get("status") in ("PASS", "FAIL") and s.get("status") in ("PASS", "FAIL") and
                "FAIL" in (c.get("status"), s.get("status")), "F3a endpoint status")
        require(not any(obj.get("_timeout") is True for obj in (c, s)), "F3a timeout contradiction")
    elif failure is None:
        require(tls_ok and not errors and e.get("failure_class") is None, "success contradiction")
    else:
        raise ValueError("unsupported failure classification")
    return errors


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
        validate_network(attempt, row)
        validate_failure_class(attempt)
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
        for role in ("client", "server"):
            endpoint = final[role]
            for key in ("handshake_duration_ns", "cpu_duration_ns", "tcp_segs_in", "tcp_segs_out", "bio_read_bytes", "bio_written_bytes"):
                value = endpoint[key]
                require(type(value) is int and value >= (1 if key in ("handshake_duration_ns", "bio_read_bytes", "bio_written_bytes") else 0), "invalid measurement: " + role + " " + key)
            require(endpoint["tcp_info_valid"] is True, "invalid TCP instrumentation")
    else:
        require(final["attempt_status"] == "FAIL" and
                final["failure_class"] in ("F3a", "F3b"), "unexpected failure")
        if final["failure_class"] == "F3b":
            validate_deadline(final)
            require(final["execution"]["process_timeout_seconds"] == 15, "primary deadline budget mismatch")
        if final["failure_class"] == "F3a":
            require(not final["measurement_errors"], "invalid measurements")
    used_seeds.update(pending)
    return final["attempt_status"]
