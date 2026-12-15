"""Independent replay of successful E1-primary decisions; no selector imports."""
import argparse
import json
import math
import hashlib

GROUPS = ("x25519", "x25519mlkem768", "mlkem768")

def replay(d):
    policy, migration, mode = (d[k] for k in ("policy", "migration", "mode"))
    supported, immediate = d["supported"], d["immediate"]
    p, n = d["loss_probability"], d["n_segments"]
    if any(type(v) is not int for v in (policy, migration, mode, supported, immediate)):
        raise ValueError("invalid integer input")
    if policy not in range(3) or migration not in range(3) or mode not in range(5):
        raise ValueError("invalid policy, migration or mode")
    if not 0 <= supported <= 7 or not 0 <= immediate <= 7 or immediate & ~supported:
        raise ValueError("invalid masks")
    if not math.isfinite(p) or not 0 <= p < 1 or len(n) != 3 or any(type(v) is not int or v < 0 for v in n):
        raise ValueError("invalid loss or segment counts")
    allowed = [c for c in range(3) if c >= max(policy, migration) and supported & (1 << c)]
    valid = sum(1 << c for c in allowed)
    if mode == 4 and p > 0 and any(n[c] <= 0 for c in allowed):
        raise ValueError("missing segment counts for admissible B3 candidates")
    if mode < 3:
        return valid, [mode] if mode in allowed else []
    return valid, sorted(allowed, key=lambda c: (
        n[c] if mode == 4 and p > 0 else 0,
        not bool(immediate & (1 << c)), -c))

def validate_seal(server):
    raw = server["first_decision_json"]
    if hashlib.sha256(raw.encode("utf-8")).hexdigest() != server["first_decision_sha256"]:
        raise ValueError("first decision digest mismatch")
    d = json.loads(raw)
    if d["parse_status"] != 0:
        raise ValueError("parse failure requires separate replay")
    metadata = d["client_hello"]
    mapping = {0x001d: 1, 0x11ec: 2, 0x0201: 4}
    supported = immediate = 0
    for group in metadata["supported_ids"]:
        supported |= mapping.get(group, 0)
    for group, length in metadata["key_shares"]:
        if not 0 < length <= 65535:
            raise ValueError("invalid share length")
        immediate |= mapping.get(group, 0)
    immediate &= supported
    if supported != d["supported"] or immediate != d["immediate_raw"]:
        raise ValueError("raw ClientHello mask mismatch")
    valid, ranked = replay(dict(d, immediate=immediate))
    expected_immediate = immediate & valid if valid else immediate
    if d["valid"] != valid or d["immediate"] != expected_immediate:
        raise ValueError("sealed authorization mismatch")
    if d["ranked_count"] != len(ranked) or d["ranked_slots"][:len(ranked)] != ranked:
        raise ValueError("sealed ranking mismatch")
    if d["alternative_count"]:
        raise ValueError("alternative selection requires separate replay")
    if ranked and (d["selected_config"] != ranked[0] or d["callback_result"] != 1 or d["failed"]):
        raise ValueError("sealed selection mismatch")
    if not ranked and (d["callback_result"] != 0 or d["failed"] != 1 or
                       d["selected_config"] != -1 or d["failure_alert"] != 40):
        raise ValueError("sealed rejection mismatch")
    return d

def validate_success(row, require_seal=False):
    server, client = row["server"], row["client"]
    if require_seal or "first_decision_json" in server or "first_decision_sha256" in server:
        sealed = validate_seal(server)
        if sealed["selected_config"] != server["selected_config"]:
            raise ValueError("sealed and final selection mismatch")
    d = server["decision"]
    valid, ranked = replay(d)
    if d["valid"] != valid or d["ranked"] != ranked:
        raise ValueError("decision replay mismatch")
    if d["alternative_count"] != 0:
        raise ValueError("alternative selection requires separate replay")
    if not ranked or server["selected_config"] != ranked[0] or d["failed"]:
        raise ValueError("selection mismatch")
    if server["group_verified"] != 1 or any(
        obj["group"].lower() != GROUPS[ranked[0]] for obj in (server, client)):
        raise ValueError("negotiated group mismatch")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("telemetry")
    parser.add_argument("--require-seal", action="store_true")
    args = parser.parse_args()
    checked = skipped = errors = 0
    with open(args.telemetry, encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            try:
                row = json.loads(line)
                if row.get("failure_class") == "F6":
                    raise ValueError("recorded F6")
                if row.get("attempt_status") != "PASS":
                    skipped += 1
                    continue
                validate_success(row, require_seal=args.require_seal)
                checked += 1
            except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
                errors += 1
                print(f"line {number}: {exc}")
    print(json.dumps({"checked": checked, "skipped": skipped, "errors": errors}))
    return int(errors != 0 or checked == 0)

if __name__ == "__main__":
    raise SystemExit(main())
