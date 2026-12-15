"""Primary runtime provenance checks; no experiment authorization."""
import hashlib
import subprocess
from pathlib import Path

EXPECTED = {
    "binary": "2289466301b743a6474cd1bc1f67e26d71d17401b4dc5444cf251d987893b81e",
    "tc": "5803f0c4caa74413f5bcdf5366cb72aaa69c4387448e3d3b9f51b8dffd9a8490",
    "openssl": "cf97dfc52c7e1a255b5f3621207863eb4b30252b702e7e523def0d26107214cb",
    "cert": "f84ac850eadfb2ef3205d4b123c0940e957c855a849c66255059e32ae89a58c1",
    "key": "f8028486221cb27839016fbd93a5b678937007df35617ae85c3cc0de769e7309",
    "ca": "8b1a862cb971ac1700697abb5507c319372fdb1e2075ff37561e0276aefa3fa5",
    "libssl": "c6f0fc1a2b2818f8a990307c5984c992513fbd0ccce5d01164b3d15dc12e3719",
    "libcrypto": "3e393ee4897b375089e5ef87873567f7033241ef209697ba4cb6ebdc29f5a0a6",
}

def verify_runtime(paths):
    if set(paths) != set(EXPECTED):
        raise ValueError("runtime role inventory")
    resolved = {k: Path(v).resolve(strict=True) for k, v in paths.items()}
    if len(set(resolved.values())) != len(EXPECTED):
        raise ValueError("runtime role collision")
    for role, path in resolved.items():
        if hashlib.sha256(path.read_bytes()).hexdigest() != EXPECTED[role]:
            raise ValueError("runtime fingerprint mismatch: " + role)
    linkage = subprocess.check_output(["ldd", str(resolved["binary"])], text=True)
    if "not found" in linkage:
        raise ValueError("unresolved runtime dependency")
    for role, soname in (("libssl", "libssl.so.3"), ("libcrypto", "libcrypto.so.3")):
        lines = [line.strip() for line in linkage.splitlines()
                 if line.strip().startswith(soname + " ")]
        if len(lines) != 1 or "=>" not in lines[0]:
            raise ValueError("runtime linkage missing: " + role)
        actual = Path(lines[0].split("=>", 1)[1].split()[0]).resolve(strict=True)
        if actual != resolved[role]:
            raise ValueError("runtime linkage mismatch: " + role)
    return {role: str(path) for role, path in resolved.items()}
