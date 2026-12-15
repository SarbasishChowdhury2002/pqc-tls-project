"""Live CPU isolation checks for the primary campaign."""
import os
from pathlib import Path
from campaign_executor import require

RESERVED = {12, 13, 14, 15}

def verify_isolation():
    require(os.geteuid() == 0, "root inspection required")
    require(os.sched_getaffinity(0) == RESERVED, "campaign affinity")
    for cpu, expected in ((12, "12-13"), (14, "14-15")):
        actual = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list").read_text().strip()
        require(actual == expected, "CPU sibling topology")
    checked = 0
    for proc in Path("/proc").glob("[0-9]*"):
        for task in (proc / "task").glob("[0-9]*"):
            try:
                cgroup = (task / "cgroup").read_text()
                affinity = os.sched_getaffinity(int(task.name))
            except (FileNotFoundError, ProcessLookupError):
                continue
            if any("/pqcexperiment.slice/" in line for line in cgroup.splitlines()):
                require(affinity <= RESERVED, "experiment task affinity")
            elif any(line.split(":")[-1].startswith(("/system.slice", "/user.slice", "/init.scope")) for line in cgroup.splitlines()):
                require(not affinity & RESERVED, "ordinary task overlap: " + task.name)
                checked += 1
    require(checked > 0, "no ordinary tasks inspected")
    return {"reserved": sorted(RESERVED), "ordinary_tasks_checked": checked}
