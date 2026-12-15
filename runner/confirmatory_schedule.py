"""Generate a draft E1-primary schedule; never authorize execution."""
import argparse
import hashlib
import json
import random
from pathlib import Path
from e1_schedule import MODES, build_plan

def build_draft(pilot, repetitions, seed, warmups=2):
    if pilot != build_plan(pilot["conditions"], pilot["repetitions"],
                           pilot["schedule_seed"], pilot["warmups"]):
        raise ValueError("invalid pilot plan")
    if type(seed) is not int or not 0 <= seed < 2**63 or seed == pilot["schedule_seed"]:
        raise ValueError("fresh schedule seed required")
    if type(repetitions) is not int or not 1 <= repetitions <= 10000:
        raise ValueError("invalid repetitions")
    if type(warmups) is not int or warmups < 0 or warmups > 100:
        raise ValueError("invalid warmups")
    conditions = [{"rtt_ms": rtt, "loss": loss,
                   "role": "positive_control" if (rtt, loss) == (100, .05)
                   else "zero_loss_control" if loss == 0 else "experimental"}
                  for rtt in (20, 100) for loss in (0., .01, .05)]
    used = {row["attempt_seed"] for row in pilot["trials"]}
    rng = random.Random(seed)
    rows = []
    for block, c in enumerate(conditions, 1):
        for rep in range(warmups + repetitions):
            modes = list(MODES)
            rng.shuffle(modes)
            for mode in modes:
                attempt = rng.getrandbits(63)
                if attempt in used:
                    raise ValueError("attempt seed collision")
                used.add(attempt)
                rows.append(dict(block_id=block, trial_id=len(rows)+1,
                    cell_id=f"{block}-{mode}", mode=mode, policy="P0",
                    migration="M0", rtt_ms=c["rtt_ms"], loss=c["loss"],
                    is_warmup=rep < warmups, repetition=rep-warmups+1,
                    attempt_seed=attempt, predicted={"B1a":0,"B1b":1,
                    "B1c":2,"B2":2,"B3":2 if c["loss"] == 0 else 0}[mode]))
    return dict(schema_version=1, dataset_class="confirmatory_primary",
                execution_authorized=False, protocol_status="draft",
                n_segments=[4,5,5], conditions=conditions,
                schedule_seed=seed, repetitions=repetitions,
                warmups=warmups, trials=rows)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pilot", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--repetitions", type=int, required=True)
    p.add_argument("--warmups", type=int, default=2)
    a = p.parse_args()
    raw = a.pilot.read_bytes()
    plan = build_draft(json.loads(raw), a.repetitions, a.seed, a.warmups)
    plan["pilot_plan_sha256"] = hashlib.sha256(raw).hexdigest()
    encoded = (json.dumps(plan, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()
    with a.output.open("xb") as f:
        f.write(encoded)
    print(hashlib.sha256(encoded).hexdigest(), a.output)
    print("DRAFT_SCHEDULE_GENERATED=PASS")
    print("EXECUTION_AUTHORIZED=NO")

if __name__ == "__main__":
    main()
