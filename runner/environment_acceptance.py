"""Read-only provenance validation; does not authorize execution."""
import hashlib
import json
import re
from pathlib import Path

def require(ok, message):
    if not ok:
        raise ValueError(message)

def digest(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1048576), b""):
            h.update(chunk)
    return h.hexdigest()

def bind_environment(raw, *, binary, cert, ca, tc, required_files,
                     client_cpu, server_cpu, openssl_build):
    env = json.loads(raw)
    require(type(env["schema_version"]) is int and env["schema_version"] == 1,
            "environment schema")
    fingerprints = {}
    for entry in env["files"]:
        path = entry["path"]
        require(isinstance(path, str) and Path(path).is_absolute() and
                path not in fingerprints, "environment path")
        require(re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]) is not None,
                "environment digest")
        fingerprints[path] = entry["sha256"]
    roles = {"binary": binary, "cert": cert, "ca": ca, "tc_binary": tc}
    paths = {key: str(Path(value).resolve(strict=True)) for key, value in roles.items()}
    require(len(set(paths.values())) == 4, "role path collision")
    for path in [*paths.values(), *(str(Path(p).resolve(strict=True)) for p in required_files)]:
        require(path in fingerprints, "missing required fingerprint: " + path)
    for path, expected in fingerprints.items():
        require(str(Path(path).resolve(strict=True)) == path and digest(path) == expected,
                "environment file mismatch: " + path)
    require(type(client_cpu) is int and type(server_cpu) is int and
            client_cpu >= 0 and server_cpu >= 0 and client_cpu != server_cpu, "endpoint CPUs")
    affinity = env["requested_affinity"]
    require(all(type(affinity.get(k)) is int for k in ("client", "server")) and
            affinity == {"client": client_cpu, "server": server_cpu}, "environment affinity")
    require({client_cpu, server_cpu}.issubset(env["collector_affinity"]), "collector affinity")
    observations = env["commands"] + [o for n in env["network"] for o in n["observations"]]
    require(len(env["commands"]) == 17 and len(env["network"]) == 2 and
            all(len(n["observations"]) == 5 for n in env["network"]) and
            all(type(o.get("returncode")) is int and o["returncode"] == 0 for o in observations),
            "environment observations")
    return dict(environment_sha256=hashlib.sha256(raw).hexdigest(),
                binary_sha256=fingerprints[paths["binary"]],
                cert_sha256=fingerprints[paths["cert"]],
                ca_sha256=fingerprints[paths["ca"]],
                tc_binary_sha256=fingerprints[paths["tc_binary"]],
                tc_binary=paths["tc_binary"], client_cpu=client_cpu,
                server_cpu=server_cpu, openssl_build=openssl_build)

def validate_manifest(manifest, binding):
    required = {"environment_sha256", "binary_sha256", "cert_sha256", "ca_sha256",
                "tc_binary_sha256", "tc_binary", "client_cpu", "server_cpu", "openssl_build"}
    require(set(binding) == required, "incomplete environment binding")
    for key in required:
        require(type(manifest.get(key)) is type(binding[key]) and
                manifest[key] == binding[key], "manifest binding: " + key)
