"""Integrated primary campaign preparation; live authorization remains disabled."""
import argparse
import hashlib
import json
from pathlib import Path
from primary_preflight import preflight
from primary_runtime import verify_runtime
from environment_acceptance import bind_environment
from campaign_executor import strict_json, require

def prepare(directory, pilot, environment, paths, source_files):
    directory = Path(directory).resolve(strict=True)
    pilot = Path(pilot).resolve(strict=True)
    inventory = preflight(directory, pilot)
    runtime = verify_runtime(paths)
    required = [*runtime.values(), pilot, *source_files,
                *(directory / n for n in ("plan.json", "excluded_seeds.json",
                    "retry_reservations.json", "preparation_report.json"))]
    raw = Path(environment).read_bytes()
    strict_json(raw)
    binding = bind_environment(raw, binary=runtime["binary"],
        cert=runtime["cert"], ca=runtime["ca"], tc=runtime["tc"],
        required_files=required, client_cpu=12, server_cpu=14,
        openssl_build="OpenSSL-3.5.9")
    return {"inventory": inventory, "runtime": runtime, "binding": binding,
            "execution_authorized": False}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("directory", "pilot", "environment", "binary", "tc",
                 "openssl", "cert", "key", "ca", "libssl", "libcrypto"):
        p.add_argument("--" + name, required=True)
    a = p.parse_args()
    root = Path(__file__).resolve().parent
    sources = sorted(root.glob("*.py"))
    paths = {k: getattr(a,k) for k in ("binary","tc","openssl","cert","key","ca","libssl","libcrypto")}
    report = prepare(a.directory, a.pilot, a.environment, paths, sources)
    print(json.dumps(report, sort_keys=True, indent=2))
    print("INTEGRATED_PREFLIGHT=PASS")
    print("EXECUTION_AUTHORIZED=NO")

if __name__ == "__main__":
    main()
