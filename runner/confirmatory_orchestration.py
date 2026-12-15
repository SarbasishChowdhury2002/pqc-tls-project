"""Campaign orchestration core; no live controller binding or execution CLI."""
from confirmatory_acceptance import accept_trial
from confirmatory_schedule import build_draft
from retry_seed_plan import reserve_retries
import hashlib
import json

def audit_draft(plan, pilot_raw):
    expected = build_draft(json.loads(pilot_raw), plan["repetitions"],
                           plan["schedule_seed"], plan["warmups"])
    expected["pilot_plan_sha256"] = hashlib.sha256(pilot_raw).hexdigest()
    if plan != expected:
        raise ValueError("draft reconstruction mismatch")
    return expected

def simulate_campaign(plan, pilot_raw, fixture_provider):
    """Offline only: provider returns (controller return code, fixture records)."""
    audit_draft(plan, pilot_raw)
    used = {r["attempt_seed"] for r in json.loads(pilot_raw)["trials"]}
    reserved = {r["attempt_seed"] for r in plan["trials"]}
    counts = {"PASS": 0, "FAIL": 0, "warmups": 0}
    for row in plan["trials"]:
        rc, records = fixture_provider(row)
        for attempt in records[2:]:
            if attempt["seed"] in reserved:
                raise ValueError("retry collides with scheduled seed")
        status = accept_trial(records, row, rc, used)
        if row["is_warmup"]:
            counts["warmups"] += 1
        else:
            counts[status] += 1
    return counts

def audit_reservations(plan_raw, pilot_raw, reservation_raw):
    """Reconstruct every reservation before any provider is called."""
    plan = json.loads(plan_raw)
    audit_draft(plan, pilot_raw)
    historical = [r["attempt_seed"] for r in json.loads(pilot_raw)["trials"]]
    retries = reserve_retries(plan["trials"], historical)
    expected = {
        "schema_version": 1,
        "protocol_status": "draft",
        "execution_authorized": False,
        "schedule_sha256": hashlib.sha256(plan_raw).hexdigest(),
        "historical_pilot_seeds": len(historical),
        "initial_seed_count": len(plan["trials"]),
        "retry_seed_count": len(retries),
        "retry_seeds": {str(k): v for k, v in retries.items()},
    }
    actual = json.loads(reservation_raw)
    if actual != expected:
        raise ValueError("reservation reconstruction mismatch")
    return plan, retries


def simulate_reserved_campaign(plan_raw, pilot_raw, reservation_raw, fixture_provider):
    """Offline provider receives a row and its exact reserved retry seed."""
    plan, retries = audit_reservations(plan_raw, pilot_raw, reservation_raw)
    used = {r["attempt_seed"] for r in json.loads(pilot_raw)["trials"]}
    counts = {"PASS": 0, "FAIL": 0, "warmups": 0}
    for row in plan["trials"]:
        retry = retries[row["trial_id"]]
        rc, records = fixture_provider(dict(row), retry)
        if len(records) == 3 and records[2]["seed"] != retry:
            raise ValueError("reserved retry seed mismatch")
        status = accept_trial(records, row, rc, used, reserved_retry_seed=retry)
        counts["warmups" if row["is_warmup"] else status] += 1
    return counts
