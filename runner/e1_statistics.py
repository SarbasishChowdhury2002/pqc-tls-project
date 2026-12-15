"""Statistical primitives for accepted E1 observations; no dataset authorization."""
import math
import numpy as np

def wilson(successes, total):
    if type(total) is not int or type(successes) is not int or not 0 <= successes <= total or total == 0:
        raise ValueError("invalid completion counts")
    z = 1.959963984540054
    p = successes / total
    d = 1 + z*z/total
    center = (p + z*z/(2*total))/d
    half = z*math.sqrt(p*(1-p)/total + z*z/(4*total*total))/d
    return max(0., center-half), min(1., center+half)

def describe(values):
    x = np.asarray(values, dtype=float)
    if x.ndim != 1 or not np.all(np.isfinite(x)) or np.any(x <= 0):
        raise ValueError("invalid latency observations")
    if not len(x):
        return {"n": 0}
    q = np.quantile(x, [.25,.5,.75,.95,.99])
    return dict(n=len(x), mean=float(x.mean()), median=float(q[1]),
                q1=float(q[0]), q3=float(q[2]), iqr=float(q[2]-q[0]),
                p95=float(q[3]), p99=float(q[4]), maximum=float(x.max()),
                minimum=float(x.min()))

def contrast(baseline, adaptive, *, seed, resamples=10000):
    """Aligned repetition groups; NaN denotes noncompletion, not missing records."""
    a, b = np.asarray(baseline, dtype=float), np.asarray(adaptive, dtype=float)
    if a.ndim != 1 or a.shape != b.shape or not len(a):
        raise ValueError("unaligned repetition groups")
    for x in (a,b):
        if np.any(np.isinf(x)) or np.any(x[np.isfinite(x)] <= 0):
            raise ValueError("invalid latency")
    x, y = a[np.isfinite(a)], b[np.isfinite(b)]
    if not len(x) or not len(y):
        return {"estimable": False}
    differences = x[:,None] - y[None,:]
    rng = np.random.default_rng(seed)
    draws = []
    for _ in range(resamples):
        i = rng.integers(0,len(a),size=len(a))
        u,v = a[i],b[i]
        u,v = u[np.isfinite(u)],v[np.isfinite(v)]
        if len(u) and len(v):
            draws.append(float(np.median(u)-np.median(v)))
    ci = np.quantile(draws,[.025,.975]).tolist() if draws else None
    return dict(estimable=True, baseline_n=len(x), adaptive_n=len(y),
                median_difference_ms=float(np.median(x)-np.median(y)),
                median_ratio=float(np.median(x)/np.median(y)),
                hodges_lehmann_ms=float(np.median(differences)),
                cliffs_delta=float((np.count_nonzero(differences>0)-np.count_nonzero(differences<0))/differences.size),
                median_difference_ci95=ci, valid_bootstrap_draws=len(draws),
                requested_bootstrap_draws=resamples)
