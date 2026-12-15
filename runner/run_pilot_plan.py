"""Execute a frozen pilot plan using the existing controller; no confirmatory runs."""
import argparse
import hashlib
import json
from pathlib import Path
import experiment_controller as controller
from decision_replay import validate_success
from e1_schedule import build_plan

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--plan", type=Path, required=True)
    p.add_argument("--directory", type=Path, required=True)
    p.add_argument("--environment", type=Path, required=True)
    p.add_argument("controller_args", nargs=argparse.REMAINDER)
    a = p.parse_args()
    raw = a.plan.read_bytes()
    plan = json.loads(raw)
    if plan["dataset_class"] != "pilot" or plan["n_segments"] != [4,5,5]:
        raise ValueError("only calibrated pilot plans supported")
    expected = build_plan(plan["conditions"], plan["repetitions"],
                          plan["schedule_seed"], plan["warmups"])
    if plan != expected:
        raise ValueError("pilot plan differs from deterministic schedule")
    rows = plan["trials"]
    if not rows or len({r["trial_id"] for r in rows}) != len(rows):
        raise ValueError("invalid trial identifiers")
    if len({r["attempt_seed"] for r in rows}) != len(rows):
        raise ValueError("duplicate seeds")
    extra = a.controller_args
    if extra and extra[0] == "--":
        extra = extra[1:]
    args = controller.build_parser().parse_args(["run", "--mode", "B2", "--output", "unused", *extra])
    if args.test_fault or args.trials != 1:
        raise ValueError("pilot requires single trials and no fault injection")
    environment_raw = a.environment.read_bytes()
    environment = json.loads(environment_raw)
    fingerprints = {entry["path"]: entry["sha256"] for entry in environment["files"]}
    for path in (a.plan, args.binary, args.cert, args.ca, args.tc_binary):
        path = Path(path).resolve()
        if fingerprints.get(str(path)) != controller.sha256_file(path):
            raise ValueError(f"environment fingerprint mismatch: {path}")
    if environment["requested_affinity"] != dict(client=args.client_cpu, server=args.server_cpu):
        raise ValueError("environment affinity mismatch")
    if args.client_cpu is None or args.server_cpu is None:
        raise ValueError("pilot requires explicit endpoint affinity")
    a.directory.mkdir(parents=True, exist_ok=False)
    (a.directory / "environment.json").write_bytes(environment_raw)
    args.environment_sha256 = hashlib.sha256(environment_raw).hexdigest()
    (a.directory / "environment.sha256").write_text(args.environment_sha256+"\n")
    (a.directory / "plan.json").write_bytes(raw)
    (a.directory / "plan.sha256").write_text(hashlib.sha256(raw).hexdigest()+"\n")
    for row in rows:
        if row["policy"] != "P0" or row["migration"] != "M0":
            raise ValueError("invalid primary policy")
        if type(row["trial_id"]) is not int or row["trial_id"] < 1:
            raise ValueError("invalid trial id")
        args.policy, args.migration = "P0", "M0"
        args.mode, args.loss, args.rtt_ms = row["mode"], row["loss"], row["rtt_ms"]
        args.dataset_class, args.n_segments = "pilot", [4,5,5]
        args.trial_context = row
        args.output = str(a.directory / f'trial-{row["trial_id"]:08d}.jsonl')
        rc = controller.cmd_run(args)
        if rc != 0:
            raise RuntimeError("critical controller failure; pilot stopped")
        for line in Path(args.output).read_text().splitlines():
            record = json.loads(line)
            if record.get("attempt_status") == "PASS":
                validate_success(record, require_seal=True)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
