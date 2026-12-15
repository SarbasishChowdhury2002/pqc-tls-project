"""Offline reservation of the existing controller's deterministic retry seeds."""
import random

def reserve_retries(rows, historical_seeds=()):
    used = set(historical_seeds)
    result = {}
    for row in rows:
        seed = row["attempt_seed"]
        if type(seed) is not int or not 0 <= seed < 2**63 or seed in used:
            raise ValueError("initial seed invalid or collision")
        used.add(seed)
    for row in rows:
        seed = row["attempt_seed"]
        trial = row["trial_id"]
        if trial in result:
            raise ValueError("duplicate trial id")
        rng = random.Random(seed)
        retry = rng.getrandbits(63)
        while retry == seed:
            retry = rng.getrandbits(63)
        if retry in used:
            raise ValueError("retry seed collision")
        used.add(retry)
        result[trial] = retry
    return result
