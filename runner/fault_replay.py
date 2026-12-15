"""Replay the fixed ten-case RA1 fault campaign; not a raw parser replay."""
import argparse
import hashlib
import json
from pathlib import Path
from decision_replay import replay

CASES = [
    ("RA1_F2", 0, 0, 0, 0),
    ("RA1_F3C", 0, 0, 2, 0),
] + [("RA1_F4", 0, 0, mode, mask)
     for mode in (3, 4) for mask in (1, 5, 7)] + [
    ("RA1_F4", 0, 0, 0, 1),
    ("RA1_F4", 1, 1, 3, 4),
]

def require(ok, message):
    if not ok:
        raise ValueError(message)

def validate(line, case):
    label, digest, raw = line.split(" ", 2)
    require(hashlib.sha256(raw.encode()).hexdigest() == digest, "digest")
    d = json.loads(raw)
    require((label, d["policy"], d["migration"], d["mode"],
             d["test_unavailable_mask"]) == case, "case identity")
    def check(**expected):
        for key, value in expected.items():
            require(d[key] == value, key)
    if label == "RA1_F3C":
        check(parse_status=2, client_hello=None, valid=0, ranked_count=0,
              selected_config=-1, callback_result=0, failed=1,
              failure_alert=50, alternative_count=0,
              alternative_exhausted=0, alternative_events=[])
        return
    check(parse_status=0)
    mapping = {29: 1, 4588: 2, 513: 4}
    supported = immediate = 0
    for group in d["client_hello"]["supported_ids"]:
        supported |= mapping.get(group, 0)
    for group, length in d["client_hello"]["key_shares"]:
        require(type(length) is int and 0 < length <= 65535, "share length")
        immediate |= mapping.get(group, 0)
    immediate &= supported
    valid, ranked = replay(dict(d, supported=supported, immediate=immediate))
    check(supported=supported, immediate_raw=immediate, valid=valid,
          immediate=immediate & valid if valid else immediate,
          ranked_count=len(ranked))
    require(d["ranked_slots"][:len(ranked)] == ranked and bool(ranked), "ranking")
    if label == "RA1_F2":
        check(selected_config=ranked[0], callback_result=0, failed=1,
              failure_alert=80, alternative_count=0,
              alternative_exhausted=0, alternative_events=[])
        return
    mask = case[-1]
    events = []
    selected = -1
    for i, candidate in enumerate(ranked):
        if not mask & (1 << candidate):
            selected = candidate
            break
        if i + 1 < len(ranked):
            events.append([candidate, ranked[i+1], 1])
    exhausted = int(selected == -1)
    check(selected_config=selected, callback_result=1-exhausted,
          failed=exhausted, failure_alert=40 if exhausted else 0,
          alternative_count=len(events), alternative_events=events,
          alternative_exhausted=exhausted)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seals", type=Path)
    args = parser.parse_args()
    lines = args.seals.read_text().splitlines()
    require(len(lines) == len(CASES), "campaign record count")
    for i, (line, case) in enumerate(zip(lines, CASES), 1):
        validate(line, case)
        print(f"CASE {i} {case[0]} PASS")
    print("FAULT_REPLAY_CHECKED=10")
    print("FAULT_REPLAY=PASS")

if __name__ == "__main__":
    main()
