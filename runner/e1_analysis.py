"""Analyze previously accepted records; caller must establish provenance and RA1."""
from collections import Counter
import numpy as np
from e1_statistics import describe, contrast, wilson

MODES = ("B1a", "B1b", "B1c", "B2", "B3")

def analyze(plan, final_attempts, *, dataset_class, seed=2026121513, resamples=10000):
    if dataset_class not in ("pilot", "confirmatory_primary") or plan["dataset_class"] != dataset_class:
        raise ValueError("dataset class mismatch")
    rows = plan["trials"]
    ids = {str(r["trial_id"]) for r in rows}
    if len(ids) != len(rows) or set(final_attempts) != ids:
        raise ValueError("incomplete or duplicate schedule")
    groups = {}
    failures = Counter()
    for row in rows:
        a = final_attempts[str(row["trial_id"])]
        if a["dataset_class"] != dataset_class or a["trial_context"] != row or a["trial_id"] != str(row["trial_id"]) or a["is_warmup"] is not row["is_warmup"]:
            raise ValueError("attempt context mismatch")
        status = a["attempt_status"]
        failure = a["failure_class"]
        if not ((status == "PASS" and failure is None) or (status == "FAIL" and failure in ("F3a","F3b"))):
            raise ValueError("unaccepted outcome")
        if row["is_warmup"]:
            continue
        key = (row["rtt_ms"], row["loss"])
        cell = groups.setdefault(key, {}).setdefault(row["mode"], {})
        rep = row["repetition"]
        if rep in cell:
            raise ValueError("duplicate repetition")
        values = {}
        for role in ("client","server"):
            if status == "PASS":
                duration = a[role]["handshake_duration_ns"]
                if type(duration) is not int or duration <= 0:
                    raise ValueError("invalid duration")
                values[role] = duration / 1e6
            else:
                values[role] = np.nan
        cell[rep] = (status, failure, values)
        if failure:
            failures[failure] += 1
    summaries, comparisons = [], []
    rng = np.random.default_rng(seed)
    expected_reps = set(range(1, plan["repetitions"]+1))
    if set(groups) != {(c["rtt_ms"],c["loss"]) for c in plan["conditions"]}:
        raise ValueError("condition coverage")
    for (rtt, loss), modes in sorted(groups.items()):
        if set(modes) != set(MODES) or any(set(modes[m]) != expected_reps for m in MODES):
            raise ValueError("unbalanced repetition groups")
        arrays = {}
        for mode in MODES:
            records = [modes[mode][r] for r in sorted(expected_reps)]
            n = len(records)
            completed = sum(s == "PASS" for s,_,_ in records)
            entry = dict(rtt_ms=rtt, loss=loss, mode=mode, scheduled=n, completed=completed,
                         completion_rate=completed/n, completion_ci95=wilson(completed,n),
                         failure_counts=dict(Counter(f for _,f,_ in records if f)))
            for role in ("client","server"):
                x = np.array([v[role] for _,_,v in records])
                arrays[mode,role] = x
                entry[role] = describe(x[np.isfinite(x)])
                entry[role+"_deadline_penalty_mean_ms"] = float(np.where(np.isfinite(x),x,15000.).mean())
            summaries.append(entry)
        for baseline in (("B2",) if loss == 0 else ("B1b","B1c","B2")):
            for role in ("client","server"):
                a,b = arrays[baseline,role],arrays["B3",role]
                result = contrast(a,b,seed=int(rng.integers(0,2**63-1)),resamples=resamples)
                penalty = float(np.where(np.isfinite(a),a,15000.).mean()-np.where(np.isfinite(b),b,15000.).mean())
                comparisons.append(dict(rtt_ms=rtt,loss=loss,baseline=baseline,adaptive="B3",
                    endpoint=role,comparison_class="AA" if loss == 0 else "primary",
                    deadline_penalty_mean_difference_ms=penalty,**result))
    return dict(dataset_class=dataset_class, bootstrap_seed=seed, resamples=resamples,
                measured=sum(x["scheduled"] for x in summaries), failures=dict(failures),
                summaries=summaries, comparisons=comparisons)
