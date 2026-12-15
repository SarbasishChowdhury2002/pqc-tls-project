"""Guarded primary entry. Live execution remains disabled pending readiness."""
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

def launch(*args, **kwargs):
    verify_entry(*args, **kwargs)
    raise ValueError("live execution locked: semantic environment and RA1 readiness incomplete")
