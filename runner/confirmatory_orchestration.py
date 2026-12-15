"""Campaign orchestration core; no live controller binding or execution CLI."""
from confirmatory_acceptance import accept_trial
from confirmatory_schedule import build_draft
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
