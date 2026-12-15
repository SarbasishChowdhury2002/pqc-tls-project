"""Generate a reproducible pilot schedule; never execute experiments."""
import argparse
import hashlib
import json
import math
import random
from pathlib import Path

MODES = ("B1a", "B1b", "B1c", "B2", "B3")

def build_plan(cells, repetitions, seed, warmups=0):
    if type(repetitions) is not int or not 10 <= repetitions <= 15:
        raise ValueError("pilot requires 10-15 repetitions")
    if type(warmups) is not int or warmups < 0:
        raise ValueError("invalid warmup count")
    if len(cells) < 3:
        raise ValueError("at least three conditions required")
    conditions = [(c["rtt_ms"], c["loss"]) for c in cells]
    if len(set(conditions)) != len(conditions):
        raise ValueError("duplicate conditions")
    for rtt, loss in conditions:
        if not math.isfinite(rtt) or rtt <= 0 or not math.isfinite(loss) or not 0 <= loss < 1:
            raise ValueError("invalid network condition")
    if not any(loss == 0 for _, loss in conditions):
        raise ValueError("zero-loss control required")
    if sum(c.get("role") == "positive_control" for c in cells) != 1:
        raise ValueError("designate exactly one positive control")
    if not any(c.get("role") == "positive_control" and c["loss"] > 0 for c in cells):
        raise ValueError("positive control must have positive loss")
    rng = random.Random(seed)
    rows = []
    for block, (rtt, loss) in enumerate(conditions, 1):
        for rep in range(warmups + repetitions):
            modes = list(MODES)
            rng.shuffle(modes)
            for mode in modes:
                predicted = {"B1a":0, "B1b":1, "B1c":2, "B2":2,
                             "B3":2 if loss == 0 else 0}[mode]
                rows.append(dict(block_id=block, trial_id=len(rows)+1,
                    cell_id=f"{block}-{mode}", mode=mode, policy="P0",
                    migration="M0", rtt_ms=rtt, loss=loss,
                    is_warmup=rep < warmups, repetition=rep-warmups+1,
                    attempt_seed=rng.getrandbits(63), predicted=predicted))
    if len({r["attempt_seed"] for r in rows}) != len(rows):
        raise ValueError("seed collision")
    return dict(schema_version=1, dataset_class="pilot", n_segments=[4,5,5],
                conditions=cells, schedule_seed=seed, repetitions=repetitions,
                warmups=warmups, trials=rows)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--conditions", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--repetitions", type=int, default=10)
    p.add_argument("--warmups", type=int, default=0)
    a = p.parse_args()
    plan = build_plan(json.loads(a.conditions.read_text()), a.repetitions,
                      a.seed, a.warmups)
    raw = (json.dumps(plan, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()
    with a.output.open("xb") as f:
        f.write(raw)
    print(hashlib.sha256(raw).hexdigest(), a.output)

if __name__ == "__main__":
    main()
