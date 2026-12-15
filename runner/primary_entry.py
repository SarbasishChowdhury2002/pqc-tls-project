"""Guarded primary entry. Live execution requires frozen authorization and live checks."""
import hashlib
import subprocess
from pathlib import Path
from campaign_executor import strict_json, require
from primary_authorization import validate_authorization
from primary_launcher import prepare

def verify_entry(root, artifacts, authorization, output, paths):
    root = Path(root).resolve(strict=True)
    revision = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    changed = subprocess.check_output(
        ["git", "-C", str(root), "diff", "HEAD", "--name-only"], text=True).splitlines()
    require(all("__pycache__/" in p and p.endswith(".pyc") for p in changed),
            "tracked source drift")
    digest = validate_authorization(authorization, artifacts,
                                    revision=revision, output=output)
    sources = sorted([*(root / "runner").glob("*.py"),
                      *(root / "src").glob("*.c"), *(root / "src").glob("*.h")])
    inventory = {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in sources}
    require(strict_json(Path(artifacts["source_inventory"]).read_bytes()) == inventory,
            "source inventory mismatch")
    directory = Path(artifacts["plan"]).resolve().parent
    for role, name in (("plan", "plan.json"), ("exclusions", "excluded_seeds.json"),
                       ("reservations", "retry_reservations.json")):
        require(Path(artifacts[role]).resolve() == directory / name,
                "campaign artifact path mismatch: " + role)
    report = prepare(directory, artifacts["pilot"], artifacts["environment"],
                     paths, sources)
    return dict(revision=revision, authorization_sha256=digest, preparation=report,
                execution_authorized=False)

def launch(root, artifacts, authorization, output, paths):
    import experiment_controller as controller
    from primary_execution import execute
    from primary_network import verify_network
    from primary_isolation import verify_isolation
    from primary_runtime import verify_runtime
    from campaign_executor import audit_inputs
    report = verify_entry(root, artifacts, authorization, output, paths)
    protocol = strict_json(Path(artifacts["protocol"]).read_bytes())
    require(protocol.get("ra1_scope") == "primary_sealed_decision_replay_not_exhaustive",
            "explicit RA1 scope required")
    require(protocol.get("positive_control") == "uncalibrated_mixed_observed_effects",
            "positive control classification")
    require(protocol.get("latency_power_established") is False, "latency power disclosure")
    runtime = report["preparation"]["runtime"]
    binding = report["preparation"]["binding"]
    verify_isolation()
    verify_network(runtime["tc"])
    plan, retries, _ = audit_inputs(*(Path(artifacts[k]).read_bytes()
        for k in ("plan", "pilot", "exclusions", "reservations")))
    rows = iter(plan["trials"])
    args = controller.build_parser().parse_args([
        "run", "--binary", runtime["binary"], "--cert", runtime["cert"],
        "--key", runtime["key"], "--ca", runtime["ca"], "--tc-binary", runtime["tc"],
        "--output", str(output), "--mode", "B1a", "--client-cpu", "12",
        "--server-cpu", "14"])
    def guard(a):
        row = next(rows)
        require(a.trial_context == row and a.reserved_retry_seed == retries[row["trial_id"]],
                "authorized row mismatch")
        require(a.mode == row["mode"] and a.policy == row["policy"] and
                a.migration == row["migration"] and a.loss == row["loss"] and
                a.rtt_ms == row["rtt_ms"], "authorized configuration mismatch")
        require(a.trials == 1 and a.test_fault is None and a.process_timeout == 15 and
                a.n_segments == [4, 5, 5], "authorized trial settings")
        require(a.environment_sha256 == binding["environment_sha256"], "environment binding")
        require(a.output == str(Path(output).resolve() / f'trial-{row["trial_id"]:08d}.jsonl'),
                "authorized output")
        verify_runtime(paths)
    return execute(Path(artifacts["plan"]).parent, artifacts["pilot"], output,
                   args, binding, primary_guard=guard)
