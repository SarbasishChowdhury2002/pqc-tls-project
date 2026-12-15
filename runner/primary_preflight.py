"""Read-only primary campaign preflight. Does not authorize or execute trials."""
import argparse
import hashlib
from pathlib import Path
from campaign_executor import audit_inputs, strict_json, require

EXPECTED = {
    "plan.json": "d45934f37c0dbc230f9bbfbd52d56eafbe9388941668af777963c12e3036f110",
    "excluded_seeds.json": "caa121b457ca9448a193528cd6f4fc3af86cb32c65394233d22894d033b4a5ac",
    "retry_reservations.json": "1c21a3187596aab3ce177116aa1a35b2bbd354c5961d4c73581e89a6fe66c13b",
}

def preflight(directory, pilot_path):
    directory = Path(directory).resolve(strict=True)
    raw = {}
    for name, expected in EXPECTED.items():
        path = directory / name
        require(path.is_file() and not path.is_symlink(), "invalid input: " + name)
        raw[name] = path.read_bytes()
        require(hashlib.sha256(raw[name]).hexdigest() == expected, "input digest: " + name)
        require(not path.stat().st_mode & 0o222, "writable input: " + name)
    pilot = Path(pilot_path).read_bytes()
    plan, retries, excluded = audit_inputs(raw["plan.json"], pilot,
        raw["excluded_seeds.json"], raw["retry_reservations.json"])
    require(plan["repetitions"] == 900 and plan["warmups"] == 2, "primary design")
    require(len(plan["trials"]) == len(retries) == 27060, "primary count")
    require(len(excluded) == 54681, "historical count")
    require(plan["execution_authorized"] is False, "unexpected authorization")
    return {"scheduled": len(plan["trials"]), "reserved": len(retries),
            "excluded": len(excluded), "execution_authorized": False}

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True)
    parser.add_argument("--pilot-plan", required=True)
    args = parser.parse_args()
    print(preflight(args.directory, args.pilot_plan))
    print("PRIMARY_PREFLIGHT=PASS")
    print("CONFIRMATORY_EXECUTION=NO")
