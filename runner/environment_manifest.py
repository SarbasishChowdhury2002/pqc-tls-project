"""Collect experimental provenance without changing system configuration."""
import argparse
import datetime
import hashlib
import json
import os
import subprocess
from pathlib import Path

def command(*args):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=20)
        return dict(argv=list(args), returncode=p.returncode,
                    stdout=p.stdout, stderr=p.stderr)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return dict(argv=list(args), error=str(exc))

def read(path):
    try:
        return Path(path).read_text().strip()
    except OSError as exc:
        return {"error":str(exc)}

def fingerprint(path):
    p = Path(path).resolve(strict=True)
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda:f.read(1048576), b""):
            h.update(chunk)
    return dict(path=str(p), sha256=h.hexdigest())

def collect(args):
    prefix = Path(args.openssl_prefix).resolve()
    openssl = str(prefix / "bin/openssl")
    files = [args.binary, args.tc, args.cert, args.ca, args.plan,
             prefix/"lib64/libssl.so.3", prefix/"lib64/libcrypto.so.3"]
    files.extend(getattr(args, 'extra_file', []))
    manifest = dict(schema_version=1,
        timestamp_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        files=[fingerprint(p) for p in files],
        requested_affinity=dict(client=args.client_cpu, server=args.server_cpu),
        collector_affinity=sorted(os.sched_getaffinity(0)),
        openssl_conf=os.environ.get("OPENSSL_CONF"),
        commands=[command(*c) for c in [
            ("git","rev-parse","HEAD"), ("git","status","--porcelain"),
            ("uname","-a"), ("lscpu","-e"), ("lscpu",), ("free","-b"),
            ("gcc","--version"), ("python3","--version"),
            ("ldd",args.binary), (openssl,"version","-a"),
            (openssl,"list","-tls1_3","-tls-groups"),
            (args.tc,"-V"), ("ip","-V"), ("ethtool","--version"),
            ("env","-u","LD_LIBRARY_PATH","tcpdump","--version"),
            ("env","-u","LD_LIBRARY_PATH","tshark","--version"),
            ("systemctl","show","system.slice","user.slice","init.scope","-p","AllowedCPUs")]],
        proc={p:read(p) for p in ["/etc/os-release","/proc/cmdline",
            "/proc/loadavg","/proc/interrupts","/proc/meminfo",
            "/sys/devices/system/cpu/isolated",
            "/sys/devices/system/cpu/intel_pstate/no_turbo",
            "/sys/fs/cgroup/cpuset.cpus.effective"]},
        cpu_governors={str(p):read(p) for p in Path("/sys/devices/system/cpu").glob("cpu[0-9]*/cpufreq/scaling_governor")},
        cpu_siblings={str(p):read(p) for p in Path("/sys/devices/system/cpu").glob("cpu[0-9]*/topology/thread_siblings_list")},
        network=[])
    for ns, dev in ((args.client_ns,args.client_dev),(args.server_ns,args.server_dev)):
        base = ["sudo","-n","ip","netns","exec",ns]
        manifest["network"].append(dict(namespace=ns, device=dev,
            observations=[command(*base,*c) for c in [
                ["ip","-j","address","show","dev",dev],
                ["ip","-j","route","show"],
                ["ethtool","-k",dev],
                ["sysctl","net.ipv4.tcp_no_metrics_save"],
                [args.tc,"-j","-s","qdisc","show","dev",dev]]]))
    return manifest

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("binary","tc","cert","ca","plan","openssl-prefix","output"):
        p.add_argument("--"+name, required=True)
    p.add_argument("--extra-file", action="append", default=[])
    p.add_argument("--client-cpu",type=int,required=True)
    p.add_argument("--server-cpu",type=int,required=True)
    p.add_argument("--client-ns",default="pqc-client")
    p.add_argument("--server-ns",default="pqc-server")
    p.add_argument("--client-dev",default="veth-c")
    p.add_argument("--server-dev",default="veth-s")
    a=p.parse_args()
    raw=(json.dumps(collect(a),sort_keys=True,indent=2)+"\n").encode()
    with open(a.output,"xb") as f:
        f.write(raw)
    print(hashlib.sha256(raw).hexdigest(),a.output)

if __name__=="__main__":
    main()
