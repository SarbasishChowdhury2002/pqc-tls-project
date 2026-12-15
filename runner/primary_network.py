"""Read-only live network readiness checks for the dedicated E1 namespaces."""
import json
import subprocess
from campaign_executor import require

def observe(*argv):
    return subprocess.check_output(argv, text=True, timeout=20).strip()

def verify_network(tc):
    results = {}
    for ns, dev, address in (("pqc-client", "veth-c", "10.200.1.1"),
                             ("pqc-server", "veth-s", "10.200.1.2")):
        require(not observe("ip", "netns", "pids", ns), "namespace occupied: " + ns)
        base = ("ip", "netns", "exec", ns)
        links = json.loads(observe(*base, "ip", "-j", "address", "show", "dev", dev))
        require(len(links) == 1, "link inventory")
        link = links[0]
        require(link["ifname"] == dev and link["mtu"] == 1500 and "UP" in link["flags"],
                "link configuration: " + ns)
        require(any(a["family"] == "inet" and a["local"] == address and a["prefixlen"] == 24
                    for a in link["addr_info"]), "IPv4 configuration: " + ns)
        features = observe(*base, "ethtool", "-k", dev)
        for feature in ("tcp-segmentation-offload", "generic-segmentation-offload",
                        "generic-receive-offload", "large-receive-offload"):
            require(any(line.strip().split()[:2] == [feature + ":", "off"]
                        for line in features.splitlines()), "offload enabled: " + feature)
        require(observe(*base, "sysctl", "-n", "net.ipv4.tcp_no_metrics_save") == "1",
                "TCP metrics caching: " + ns)
        qdisc = json.loads(observe(*base, str(tc), "-j", "qdisc", "show", "dev", dev))
        require(len(qdisc) == 1 and qdisc[0]["kind"] == "noqueue",
                "unexpected idle qdisc: " + ns)
        results[ns] = dict(device=dev, address=address, mtu=1500, offloads="off",
                           tcp_no_metrics_save=1, qdisc="noqueue")
    return results
