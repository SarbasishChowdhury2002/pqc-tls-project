"""Explicit campaign authorization record validation; does not unlock controller."""
import hashlib
from pathlib import Path
from campaign_executor import strict_json, require

ROLES = ("plan", "pilot", "exclusions", "reservations", "environment", "protocol", "source_inventory")

def validate_authorization(path, artifacts, *, revision, output):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), "authorization file")
    require(not path.stat().st_mode & 0o222, "writable authorization")
    record = strict_json(path.read_bytes())
    require(set(record) == {"schema_version", "experiment", "execution_authorized",
        "revision", "output", "artifacts"}, "authorization schema")
    require(type(record["schema_version"]) is int and record["schema_version"] == 1,
            "authorization version")
    require(record["experiment"] == "E1-primary", "authorization experiment")
    require(record["execution_authorized"] is True, "execution not authorized")
    require(record["revision"] == revision, "authorization revision")
    require(record["output"] == str(Path(output).resolve()), "authorization output")
    require(not Path(output).exists(), "output already exists")
    require(set(artifacts) == set(ROLES), "artifact roles")
    require(set(record["artifacts"]) == set(ROLES), "authorization artifact roles")
    resolved = set()
    for role in ROLES:
        p = Path(artifacts[role])
        require(p.is_file() and not p.is_symlink(), "artifact file: " + role)
        require(not p.stat().st_mode & 0o222, "writable artifact: " + role)
        require(p.resolve() not in resolved, "artifact role collision")
        resolved.add(p.resolve())
        require(record["artifacts"][role] == hashlib.sha256(p.read_bytes()).hexdigest(),
                "authorization digest: " + role)
    env = strict_json(Path(artifacts["environment"]).read_bytes())
    require("synthetic_test_fixture" not in env, "synthetic environment")
    protocol = strict_json(Path(artifacts["protocol"]).read_bytes())
    require(protocol.get("status") == "frozen", "protocol not frozen")
    require(protocol.get("experiment") == "E1-primary", "protocol experiment")
    return hashlib.sha256(path.read_bytes()).hexdigest()
