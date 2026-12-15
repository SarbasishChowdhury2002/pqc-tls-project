"""Offline campaign integration. No live controller invocation or authorization."""
import hashlib
import json
from confirmatory_orchestration import audit_draft
from retry_seed_plan import reserve_retries
from confirmatory_acceptance import accept_trial
from environment_acceptance import bind_environment, validate_manifest

def require(ok, message):
    if not ok:
        raise ValueError(message)

def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    def invalid(value):
        raise ValueError("nonfinite JSON constant: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)

def directional(seed):
    values = [int.from_bytes(hashlib.sha256(
        b"pqc-tls-netem-v1\0" + str(seed).encode() + b"\0" + role
    ).digest()[:8], "big") or 1 for role in (b"client-egress", b"server-egress")]
    if values[0] == values[1]:
        values[1] = (values[1] + 1) % (2**64) or 1
    return values

def audit_inputs(plan_raw, pilot_raw, excluded_raw, reservation_raw):
    plan = strict_json(plan_raw)
    pilot = strict_json(pilot_raw)
    expected = audit_draft(plan, pilot_raw)
    require(canonical(plan) == canonical(expected), "schedule type mismatch")
    excluded = strict_json(excluded_raw)
    require(isinstance(excluded, list) and all(type(s) is int and 0 <= s < 2**63
            for s in excluded) and len(set(excluded)) == len(excluded), "exclusion inventory")
    require({r["attempt_seed"] for r in pilot["trials"]}.issubset(excluded),
            "missing pilot exclusions")
    retries = reserve_retries(plan["trials"], excluded)
    expected = dict(schema_version=1, protocol_status="draft", execution_authorized=False,
                    schedule_sha256=hashlib.sha256(plan_raw).hexdigest(),
                    excluded_sha256=hashlib.sha256(excluded_raw).hexdigest(),
                    retry_seeds={str(k): v for k, v in retries.items()})
    require(canonical(strict_json(reservation_raw)) == canonical(expected), "reservation mismatch")
    seeds = set(excluded) | {r["attempt_seed"] for r in plan["trials"]} | set(retries.values())
    seen = set()
    for seed in seeds:
        for value in directional(seed):
            require(value not in seen, "directional seed collision")
            seen.add(value)
    return plan, retries, set(excluded)

def execute_offline(plan_raw, pilot_raw, excluded_raw, reservation_raw,
                    environment_raw, environment_kwargs, fixture_provider):
    plan, retries, used = audit_inputs(plan_raw, pilot_raw, excluded_raw, reservation_raw)
    binding = bind_environment(environment_raw, **environment_kwargs)
    env = strict_json(environment_raw)
    hashes = {f["sha256"] for f in env["files"]}
    for raw in (plan_raw, pilot_raw, excluded_raw, reservation_raw):
        require(hashlib.sha256(raw).hexdigest() in hashes, "unbound campaign input")
    counts = {"PASS": 0, "FAIL": 0, "warmups": 0, "attempts": 0, "retries": 0}
    run_ids = set()
    for row in plan["trials"]:
        retry = retries[row["trial_id"]]
        rc, records = fixture_provider(dict(row), retry)
        require(bool(records), "missing records")
        manifest = records[0]
        validate_manifest(manifest, binding)
        run_id = manifest["run_id"]
        require(isinstance(run_id, str) and bool(run_id) and run_id not in run_ids,
                "duplicate or invalid run id")
        status = accept_trial(records, row, rc, used, reserved_retry_seed=retry)
        run_ids.add(run_id)
        counts["warmups" if row["is_warmup"] else status] += 1
        counts["attempts"] += len(records) - 1
        counts["retries"] += len(records) - 2
    return counts
