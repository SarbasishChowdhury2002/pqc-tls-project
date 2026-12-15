"""Primary execution orchestration. Controller authorization remains locked."""
import hashlib
import json
import os
from pathlib import Path
from campaign_executor import audit_inputs, require
from environment_acceptance import validate_manifest
from confirmatory_acceptance import accept_trial
from controller_provider import make_provider

def append_event(stream, event):
    stream.write(json.dumps(event, sort_keys=True, allow_nan=False) + "\n")
    stream.flush()
    os.fsync(stream.fileno())

def execute(directory, pilot, output, args, binding, *, primary_guard=None):
    """Consume a fresh directory only; never resume or discard failed evidence."""
    directory = Path(directory)
    plan, retries, used = audit_inputs(
        (directory / "plan.json").read_bytes(), Path(pilot).read_bytes(),
        (directory / "excluded_seeds.json").read_bytes(),
        (directory / "retry_reservations.json").read_bytes())
    output = Path(output)
    output.mkdir(exist_ok=False)
    counts = dict(PASS=0, FAIL=0, warmups=0, attempts=0, retries=0)
    run_ids = set()
    with (output / "journal.jsonl").open("x") as journal:
        append_event(journal, dict(event="start", scheduled=len(plan["trials"]),
                                  environment_sha256=binding["environment_sha256"]))
        try:
            provider = (make_provider(args, output, binding) if primary_guard is None else
                        make_provider(args, output, binding, primary_guard=primary_guard))
            for row in plan["trials"]:
                trial = row["trial_id"]
                append_event(journal, dict(event="started", trial_id=trial))
                rc, records = provider(dict(row), retries[trial])
                require(bool(records), "missing records")
                validate_manifest(records[0], binding)
                run_id = records[0]["run_id"]
                require(isinstance(run_id, str) and bool(run_id) and run_id not in run_ids,
                        "duplicate or invalid run id")
                status = accept_trial(records, row, rc, used, reserved_retry_seed=retries[trial])
                run_ids.add(run_id)
                raw = output / f"trial-{trial:08d}.jsonl"
                digest = hashlib.sha256(raw.read_bytes()).hexdigest()
                append_event(journal, dict(event="accepted", trial_id=trial, rc=rc,
                    status=status, attempts=len(records)-1, sha256=digest))
                counts["warmups" if row["is_warmup"] else status] += 1
                counts["attempts"] += len(records)-1
                counts["retries"] += len(records)-2
            require(counts["PASS"] + counts["FAIL"] + counts["warmups"] ==
                    len(plan["trials"]), "incomplete campaign")
            append_event(journal, dict(event="complete", counts=counts))
        except BaseException as exc:
            append_event(journal, dict(event="aborted", error=type(exc).__name__,
                                      message=str(exc)))
            raise
    return counts
