#!/usr/bin/env python3
"""Controller and append-only telemetry for one-connection PQC/TLS trials."""

from __future__ import annotations
import argparse
import hashlib
import json
import os
import random
import secrets
import select
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Callable, Any

MODES = {"B1a": 0, "B1b": 1, "B1c": 2, "B2": 3, "B3": 4}
POLICIES = {"P0": 0, "P1": 1, "P2": 2}
MIGRATIONS = {"M0": 0, "M1": 1, "M2": 2}


class TelemetryError(Exception):
    pass


class MeasurementRecordError(TelemetryError):
    """The trial process completed but its measurement record is absent/invalid."""
    pass


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def append_record(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        # One write per record; fsync ensures the attempt is durable before retry.
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short telemetry write")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)


def validate_measurements(client: dict, server: dict) -> list[str]:
    """Validate instrumentation presence/shape, not whether TLS succeeded."""
    errors = []
    for role, obj in (("client", client), ("server", server)):
        if not isinstance(obj, dict):
            errors.append(f"{role}_record_missing")
            continue
        duration = obj.get("handshake_duration_ns")
        if not isinstance(duration, int) or duration <= 0:
            errors.append(f"{role}_handshake_duration_invalid")
        cpu = obj.get("cpu_duration_ns")
        if not isinstance(cpu, int) or cpu < 0:
            errors.append(f"{role}_cpu_duration_invalid")
        if obj.get("tcp_info_valid") is not True:
            errors.append(f"{role}_tcp_info_unavailable")
        for key in ("tcp_segs_in", "tcp_segs_out", "bio_read_bytes", "bio_written_bytes"):
            value = obj.get(key)
            if not isinstance(value, int) or value < 0:
                errors.append(f"{role}_{key}_invalid")
        # TLS handshake necessarily exchanges bytes; zero BIO totals means the
        # expected measurement source was not collected.
        if isinstance(obj.get("bio_read_bytes"), int) and obj["bio_read_bytes"] <= 0:
            errors.append(f"{role}_bio_read_empty")
        if isinstance(obj.get("bio_written_bytes"), int) and obj["bio_written_bytes"] <= 0:
            errors.append(f"{role}_bio_written_empty")
    return errors


def run_with_f7_retry(
    trial_id: str,
    initial_seed: int,
    attempt_runner: Callable[[int, int], tuple[dict, dict, dict]],
    telemetry_path: Path,
    max_attempts: int = 2,
    test_fault: str | None = None,
    dataset_class: str = "compliance",
    is_warmup: bool = False,
    trial_context: dict | None = None,
    reserved_retry_seed: int | None = None,
) -> dict:
    """Run attempt(s), append every attempt, retry F7 with a fresh seed."""
    if reserved_retry_seed is not None:
        if (type(reserved_retry_seed) is not int or
                not 0 <= reserved_retry_seed < 2**63 or
                reserved_retry_seed == initial_seed or max_attempts != 2):
            raise ValueError("invalid reserved retry seed")
    rng = random.Random(initial_seed)
    seeds = set()
    for attempt_no in range(1, max_attempts + 1):
        seed = (initial_seed if attempt_no == 1 else
                reserved_retry_seed if reserved_retry_seed is not None else
                rng.getrandbits(63))
        while seed in seeds:
            seed = rng.getrandbits(63)
        seeds.add(seed)
        try:
            client, server, execution = attempt_runner(attempt_no, seed)
        except MeasurementRecordError as exc:
            # Missing/malformed measurement output is F7; preserve the attempt.
            client = {"role": "client", "status": "UNAVAILABLE"}
            server = {"role": "server", "status": "UNAVAILABLE"}
            execution = {
                "failure_class": "F7",
                "measurement_record_error": f"{type(exc).__name__}:{exc}",
                "attempt": attempt_no,
                "seed": seed,
                **getattr(exc, "execution_metadata", {}),
            }
        except Exception as exc:
            # Process startup, controller, and harness errors are not F7.
            # They invalidate the run but must not trigger a measurement retry.
            client = {"role": "client", "status": "UNAVAILABLE"}
            server = {"role": "server", "status": "UNAVAILABLE"}
            execution = {
                "failure_class": "HARNESS_ERROR",
                "runner_exception": f"{type(exc).__name__}:{exc}",
                "attempt": attempt_no,
                "seed": seed,
                **getattr(exc, "execution_metadata", {}),
            }

        # Fault injection is restricted to compliance tests and is applied at
        # the validation boundary, never to the production TLS executable.
        injected = bool(test_fault and attempt_no == 1)
        if injected:
            if test_fault == "missing_client_duration":
                client.pop("handshake_duration_ns", None)
            elif test_fault == "invalid_client_tcp_info":
                client["tcp_info_valid"] = False
            elif test_fault == "missing_server_bio":
                server.pop("bio_written_bytes", None)
            else:
                raise ValueError(f"unknown test fault: {test_fault}")

        measurement_errors = validate_measurements(client, server)
        tls_ok = (
            client.get("status") == "PASS"
            and server.get("status") == "PASS"
            and server.get("group_verified") == 1
            and client.get("group") == server.get("group")
        )
        failure_class = None
        if (execution.get("failure_class") == "F6" or
                (server.get("ssl_result") == 1 and server.get("group_verified") != 1) or
                (client.get("status") == "PASS" and server.get("status") == "PASS"
                 and client.get("group") != server.get("group"))):
            failure_class = "F6"
        elif execution.get("failure_class") == "F2":
            failure_class = "F2"
        elif execution.get("failure_class") == "F3b":
            # A deadline-censored handshake remains F3b, not an instrumentation
            # defect merely because a killed process could not flush measurements.
            failure_class = "F3b"
        elif execution.get("failure_class") == "HARNESS_ERROR":
            failure_class = "HARNESS_ERROR"
        elif execution.get("failure_class") == "F7" or measurement_errors:
            failure_class = "F7"
        elif not tls_ok:
            failure_class = execution.get("failure_class") or "F3a"

        record = {
            "schema_version": "1.0",
            "trial_id": trial_id,
            "attempt": attempt_no,
            "seed": seed,
            "fault_injection": injected,
            "is_warmup": is_warmup,
            "trial_context": trial_context,
            "dataset_class": dataset_class,
            "seed_semantics": "attempt_seed_SHA256_derived_directional_netem_PRNG_seeds; replay_conditional_on_identical_packet_order",
            "netem_client_seed": execution.get("netem_client_seed"),
            "netem_server_seed": execution.get("netem_server_seed"),
            "netem_client_qdisc_readback": execution.get("netem_client_qdisc_readback"),
            "netem_server_qdisc_readback": execution.get("netem_server_qdisc_readback"),
            "attempt_status": "INVALID" if failure_class in ("F2", "F6", "F7", "HARNESS_ERROR") else ("PASS" if tls_ok and failure_class is None else "FAIL"),
            "failure_class": failure_class,
            "measurement_errors": measurement_errors,
            "client": client,
            "server": server,
            "execution": execution,
            "timestamp_unix_ns": time.time_ns(),
        }
        append_record(telemetry_path, record)

        if failure_class == "F7" and attempt_no < max_attempts:
            continue
        return {
            "trial_id": trial_id,
            "attempts": attempt_no,
            "final_status": record["attempt_status"],
            "failure_class": failure_class,
            "seeds": sorted(seeds),
            "telemetry": str(telemetry_path),
        }
    raise AssertionError("unreachable")


def parse_last_json(stdout: str, role: str) -> dict:
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            obj = json.loads(line)
            if obj.get("role") != role:
                raise TelemetryError(f"expected {role} JSON result")
            if obj.get("record_type") == "first_decision":
                continue
            if obj.get("status") not in ("PASS", "FAIL"):
                raise TelemetryError("invalid final result")
            return obj
    raise TelemetryError(f"{role} emitted no JSON result")


def recover_first_decision(stdout: str, result: dict) -> None:
    """Recover a complete early event; never manufacture outcome measurements."""
    events = []
    for line in stdout.splitlines():
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            raise TelemetryError("malformed server JSON")
        if obj.get("record_type") == "first_decision":
            events.append(obj)
    if not events:
        return
    if len(events) != 1 or events[0].get("role") != "server":
        raise TelemetryError("invalid early decision event count or role")
    event = events[0]
    raw = event.get("first_decision_json")
    digest = event.get("first_decision_sha256")
    if not isinstance(raw, str) or hashlib.sha256(raw.encode()).hexdigest() != digest:
        raise TelemetryError("early decision digest mismatch")
    for key in ("first_decision_json", "first_decision_sha256"):
        if key in result and result[key] != event[key]:
            raise TelemetryError("early/final decision mismatch")
        result[key] = event[key]
    result["_early_decision_received"] = True


def ns_exec(namespace: str, command: list[str], sudo_command: str = "sudo") -> list[str]:
    # Root-run campaigns must own the endpoint directly for deadline cleanup.
    prefix = [] if os.geteuid() == 0 else [sudo_command]
    return [*prefix, "ip", "netns", "exec", namespace, *command]


def derive_netem_seeds(attempt_seed: int) -> tuple[int, int]:
    """Derive stable, independent unsigned-64-bit seeds for each egress."""
    if not isinstance(attempt_seed, int) or attempt_seed < 0:
        raise ValueError("attempt_seed must be a non-negative integer")
    def derive(direction: bytes) -> int:
        digest = hashlib.sha256(b"pqc-tls-netem-v1\0" + str(attempt_seed).encode() + b"\0" + direction).digest()
        value = int.from_bytes(digest[:8], "big", signed=False)
        return value or 1
    client_seed = derive(b"client-egress")
    server_seed = derive(b"server-egress")
    if client_seed == server_seed:  # cryptographically negligible; deterministic guard
        server_seed = (server_seed + 1) & ((1 << 64) - 1) or 1
    return client_seed, server_seed


class NetemConfigurationError(TelemetryError):
    pass


def _run_privileged(args, namespace: str, command: list[str], *, check: bool = True):
    return subprocess.run(
        [args.sudo_command, "ip", "netns", "exec", namespace, *command],
        check=check, capture_output=True, text=True,
    )


def _readback_netem_seed(args, namespace: str, dev: str, expected_seed: int) -> str:
    result = _run_privileged(args, namespace,
                             [args.tc_binary, "-d", "qdisc", "show", "dev", dev])
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    matching = [line for line in lines if line.startswith("qdisc netem ") and " root " in f" {line} "]
    if len(matching) != 1:
        raise NetemConfigurationError(
            f"expected one root netem qdisc for {namespace}/{dev}; got {result.stdout!r}"
        )
    match = re.search(r"\bseed\s+(\d+)\b", matching[0])
    if not match or int(match.group(1)) != expected_seed:
        raise NetemConfigurationError(
            f"netem seed readback mismatch for {namespace}/{dev}: "
            f"expected={expected_seed} output={matching[0]!r}"
        )
    return matching[0]


def configure_netem(args, loss_probability: float,
                    client_seed: int, server_seed: int) -> dict[str, Any]:
    """Install independently seeded netem qdiscs and verify both via tc readback."""
    one_way_ms = args.rtt_ms / 2.0
    loss_pct = loss_probability * 100.0
    entries = (
        (args.client_ns, args.client_dev, client_seed),
        (args.server_ns, args.server_dev, server_seed),
    )
    # Remove stale qdiscs first so each attempt starts a new PRNG stream.
    clear_netem(args)
    try:
        for namespace, dev, seed in entries:
            _run_privileged(args, namespace, [
                args.tc_binary, "qdisc", "add", "dev", dev, "root", "netem",
                "limit", "1000", "delay", f"{one_way_ms:.3f}ms",
                "loss", "random", f"{loss_pct:.6f}%", "seed", str(seed),
            ])
        client_readback = _readback_netem_seed(args, args.client_ns, args.client_dev, client_seed)
        server_readback = _readback_netem_seed(args, args.server_ns, args.server_dev, server_seed)
        return {
            "client_seed": client_seed,
            "server_seed": server_seed,
            "client_qdisc_readback": client_readback,
            "server_qdisc_readback": server_readback,
            "loss_probability": loss_probability,
            "one_way_delay_ms": one_way_ms,
        }
    except Exception as exc:
        clear_netem(args)
        if isinstance(exc, NetemConfigurationError):
            raise
        raise NetemConfigurationError(f"netem configuration/readback failed: {exc}") from exc


def capture_netem_stats(args) -> dict[str, Any]:
    """Capture pre-cleanup qdisc counters for both netem egress directions."""
    result: dict[str, Any] = {}
    for label, namespace, dev in (
        ("client", args.client_ns, args.client_dev),
        ("server", args.server_ns, args.server_dev),
    ):
        key = f"netem_{label}_stats"
        try:
            proc = _run_privileged(
                args, namespace,
                [args.tc_binary, "-s", "qdisc", "show", "dev", dev],
            )
            raw = proc.stdout.strip()
            result[key + "_raw"] = raw
            sent = re.search(
                r"\bSent\s+(\d+)\s+bytes\s+(\d+)\s+pkt\b",
                raw,
            )
            dropped = re.search(r"\bdropped\s+(\d+)\b", raw)
            overlimits = re.search(r"\boverlimits\s+(\d+)\b", raw)
            if not (sent and dropped and overlimits):
                result[key + "_parse_error"] = "expected tc -s counters not found"
                continue
            result[key] = {
                "sent_bytes": int(sent.group(1)),
                "sent_packets": int(sent.group(2)),
                "dropped_packets": int(dropped.group(1)),
                "overlimits": int(overlimits.group(1)),
            }
        except Exception as exc:
            result[key + "_error"] = f"{type(exc).__name__}:{exc}"
    return result


def clear_netem(args) -> None:
    for namespace, dev in ((args.client_ns, args.client_dev), (args.server_ns, args.server_dev)):
        _run_privileged(args, namespace,
                        [args.tc_binary, "qdisc", "del", "dev", dev, "root"],
                        check=False)

def _tail_text(value: bytes | str | None, limit: int = 2000) -> str:
    """Return a bounded, JSON-safe diagnostic tail from subprocess output."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode(errors="replace")
    return value[-limit:]


def _kill_and_collect(proc: subprocess.Popen) -> tuple[bytes, bytes]:
    """Kill a still-running child and always reap it, preserving captured output."""
    if proc.poll() is None:
        proc.kill()
    stdout, stderr = proc.communicate()
    return stdout or b"", stderr or b""


def real_attempt(args, port: int, attempt_no: int, seed: int) -> tuple[dict, dict, dict]:
    binary = str(Path(args.binary).resolve())
    server_cpu = getattr(args, "server_cpu", None)
    client_cpu = getattr(args, "client_cpu", None)
    server_prefix = ["taskset", "-c", str(server_cpu)] if server_cpu is not None else []
    client_prefix = ["taskset", "-c", str(client_cpu)] if client_cpu is not None else []
    server_cmd = ns_exec(args.server_ns, server_prefix + [
        binary, "server", str(port), args.server_ip, args.cert, args.key,
        str(POLICIES[args.policy]), str(MIGRATIONS[args.migration]),
        str(MODES[args.mode]), str(args.loss), *map(str, args.n_segments)
    ], args.sudo_command)
    client_cmd = ns_exec(args.client_ns, client_prefix + [
        binary, "client", str(port), args.server_ip, args.ca, args.hostname
    ], args.sudo_command)

    server = subprocess.Popen(server_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=False, bufsize=0)
    client_proc = None
    try:
        # Server startup is a separate harness phase. The shared handshake
        # deadline begins only after READY, immediately before client launch.
        ready, _, _ = select.select([server.stdout], [], [], args.process_timeout)
        if not ready:
            _, err = _kill_and_collect(server)
            raise TimeoutError(f"server readiness timeout: {_tail_text(err)}")

        ready_bytes = bytearray()
        while not ready_bytes.endswith(b"\n") and len(ready_bytes) < 128:
            chunk = os.read(server.stdout.fileno(), 1)
            if not chunk:
                break
            ready_bytes.extend(chunk)
        ready_line = ready_bytes.decode(errors="replace").strip()
        if ready_line != "READY":
            out, err = server.communicate()
            raise RuntimeError(
                f"server did not become ready: {ready_line} "
                f"stdout={_tail_text(out)!r} stderr={_tail_text(err)!r}"
            )

        deadline = time.monotonic() + args.process_timeout
        started = time.monotonic()
        client_proc = subprocess.Popen(
            client_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=False, bufsize=0
        )
        client_timed_out = False
        server_timed_out = False

        try:
            client_out, client_err = client_proc.communicate(
                timeout=max(0.0, deadline - time.monotonic())
            )
        except subprocess.TimeoutExpired:
            client_timed_out = True
            client_out, client_err = _kill_and_collect(client_proc)

        if client_timed_out:
            # The shared deadline has expired. Stop the peer as well; do not
            # grant it a second full timeout window.
            if server.poll() is None:
                server_timed_out = True
                server_out, server_err = _kill_and_collect(server)
            else:
                server_out, server_err = server.communicate()
            server_out = server_out or b""
            server_err = server_err or b""
        else:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                server_out, server_err = server.communicate(timeout=remaining)
                server_out = server_out or b""
                server_err = server_err or b""
            except subprocess.TimeoutExpired:
                server_timed_out = True
                server_out, server_err = _kill_and_collect(server)

        # A timed-out process may have emitted partial output but no final JSON.
        # Preserve that evidence instead of misclassifying F3b as an F7 defect.
        if client_timed_out:
            client_obj = {"role": "client", "status": "FAIL", "_timeout": True}
        else:
            client_text = _tail_text(client_out, limit=max(len(client_out or b""), 2000))
            try:
                client_obj = parse_last_json(client_text, "client")
            except TelemetryError as exc:
                if client_proc.returncode == 0:
                    raise MeasurementRecordError(
                        f"client measurement output: {exc}"
                    ) from exc
                raise RuntimeError(
                    f"client process failed without a result record: "
                    f"rc={client_proc.returncode}: {exc}; "
                    f"stderr={_tail_text(client_err)!r}"
                ) from exc

        client_obj["_process_returncode"] = client_proc.returncode
        client_obj["_stdout_tail"] = _tail_text(client_out)
        client_obj["_stderr_tail"] = _tail_text(client_err)

        if server_timed_out:
            server_obj = {"role": "server", "status": "FAIL", "_timeout": True}
        else:
            server_text = _tail_text(server_out, limit=max(len(server_out or b""), 2000))
            try:
                server_obj = parse_last_json(server_text, "server")
            except TelemetryError as exc:
                if client_timed_out:
                    # The peer was stopped because the shared deadline expired;
                    # partial server output remains diagnostic evidence.
                    server_obj = {
                        "role": "server", "status": "FAIL",
                        "_result_record_unavailable": str(exc)
                    }
                elif server.returncode == 0:
                    raise MeasurementRecordError(
                        f"server measurement output: {exc}"
                    ) from exc
                else:
                    raise RuntimeError(
                        f"server process failed without a result record: "
                        f"rc={server.returncode}: {exc}; "
                        f"stderr={_tail_text(server_err)!r}"
                    ) from exc

        recover_first_decision(
            server_out.decode("utf-8"), server_obj
        )
        server_obj["_process_returncode"] = server.returncode
        server_obj["_stdout_tail"] = _tail_text(server_out)
        server_obj["_stderr_tail"] = _tail_text(server_err)

        failure = "F3b" if client_timed_out or server_timed_out else None
        elapsed = time.monotonic() - started
        return client_obj, server_obj, {
            "attempt": attempt_no,
            "seed": seed,
            "failure_class": failure,
            "timeout_reason": (
                "shared_handshake_deadline"
                if failure == "F3b" else None
            ),
            "process_timeout_seconds": args.process_timeout,
            "handshake_attempt_elapsed_seconds": elapsed,
            "deadline_monotonic": deadline,
            "client_timed_out": client_timed_out,
            "server_timed_out": server_timed_out,
            "client_command": client_cmd,
            "server_command": server_cmd,
            "client_returncode": client_proc.returncode,
            "server_returncode": server.returncode,
            "client_stdout_tail": _tail_text(client_out),
            "client_stderr_tail": _tail_text(client_err),
            "server_stdout_tail": _tail_text(server_out),
            "server_stderr_tail": _tail_text(server_err),
        }
    finally:
        if client_proc is not None and client_proc.poll() is None:
            _kill_and_collect(client_proc)
        if server.poll() is None:
            _kill_and_collect(server)


def cmd_run(args, *, primary_guard=None) -> int:
    client_cpu = getattr(args, "client_cpu", None)
    server_cpu = getattr(args, "server_cpu", None)
    if (client_cpu is None) != (server_cpu is None):
        raise ValueError("specify both endpoint CPUs or neither")
    if client_cpu is not None:
        allowed = os.sched_getaffinity(0)
        if client_cpu == server_cpu or not {client_cpu, server_cpu} <= allowed:
            raise ValueError("endpoint CPUs must be distinct and available")
        siblings = Path(f"/sys/devices/system/cpu/cpu{client_cpu}/topology/thread_siblings_list").read_text().strip()
        for item in siblings.split(","):
            bounds = item.split("-")
            if int(bounds[0]) <= server_cpu <= int(bounds[-1]):
                raise ValueError("endpoint CPUs must not share a physical core")
    if args.trials < 1 or args.trials > 100000:
        raise ValueError("trials must be 1..100000")
    if not 0 <= args.loss < 1:
        raise ValueError("loss must satisfy 0 <= p < 1")
    if args.mode == "B3" and args.loss > 0 and any(n <= 0 for n in args.n_segments):
        raise ValueError("B3 with positive loss requires positive n(C) values")
    if args.test_fault is not None:
        if args.dataset_class != "compliance":
            raise ValueError("--test-fault is restricted to dataset-class compliance")
        if args.trials != 1:
            raise ValueError("--test-fault requires exactly one trial")
    # Confirmatory execution remains locked until protocol freeze and RA-1 exist.
    if args.dataset_class.startswith("confirmatory_"):
        if args.dataset_class != "confirmatory_primary" or primary_guard is None:
            raise ValueError("confirmatory execution locked: readiness gates incomplete")
        primary_guard(args)
    reserved_retry = getattr(args, "reserved_retry_seed", None)
    if reserved_retry is not None:
        context = getattr(args, "trial_context", None)
        if (args.trials != 1 or not context or
                type(reserved_retry) is not int or
                not 0 <= reserved_retry < 2**63 or
                type(context["attempt_seed"]) is not int or
                not 0 <= context["attempt_seed"] < 2**63 or
                reserved_retry == context["attempt_seed"]):
            raise ValueError("invalid single-trial retry reservation")
    output = Path(args.output)
    rng = random.Random(args.schedule_seed)
    run_id = str(uuid.uuid4())
    env = {
        "client_cpu": client_cpu, "server_cpu": server_cpu,
        "environment_sha256": getattr(args, "environment_sha256", None),
        "run_id": run_id, "binary_sha256": sha256_file(Path(args.binary)),
        "cert_sha256": sha256_file(Path(args.cert)), "ca_sha256": sha256_file(Path(args.ca)),
        "policy": args.policy, "migration": args.migration, "mode": args.mode,
        "loss_probability": args.loss, "rtt_ms": args.rtt_ms,
        "n_segments": args.n_segments, "schedule_seed": args.schedule_seed,
        "openssl_build": args.openssl_build,
        "dataset_class": args.dataset_class,
        "test_fault": args.test_fault,
        "reserved_retry_seed": reserved_retry,
        "tc_binary": str(Path(args.tc_binary).resolve()),
        "tc_binary_sha256": sha256_file(Path(args.tc_binary)),
        "seed_semantics": "attempt_seed_SHA256_derived_directional_netem_PRNG_seeds; replay_conditional_on_identical_packet_order",
        "seed_derivation": "SHA256(pqc-tls-netem-v1\0 || decimal_attempt_seed || 0\0 || direction) first_64_bits_big_endian; zero_mapped_to_one",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb"):
        pass
    append_record(output, {"record_type": "run_manifest", **env})
    summaries = []
    for i in range(args.trials):
        context = getattr(args, "trial_context", None)
        trial_id = str(context["trial_id"]) if context else f"{run_id}-{i+1:06d}"
        initial_seed = context["attempt_seed"] if context else rng.getrandbits(63)
        port = args.port_base + (i % 1000)
        def runner(attempt_no, seed):
            client_seed, server_seed = derive_netem_seeds(seed)
            netem = configure_netem(args, args.loss, client_seed, server_seed)
            attempt_metadata = {
                "netem_client_seed": client_seed,
                "netem_server_seed": server_seed,
                "netem_client_qdisc_readback": netem["client_qdisc_readback"],
                "netem_server_qdisc_readback": netem["server_qdisc_readback"],
            }
            execution = None
            caught_exception = None
            try:
                client, server, execution = real_attempt(args, port, attempt_no, seed)
                execution.update(attempt_metadata)
                return client, server, execution
            except Exception as exc:
                caught_exception = exc
                exc.execution_metadata = dict(attempt_metadata)
                raise
            finally:
                # Capture realized qdisc counters before deleting the qdiscs.
                stats = capture_netem_stats(args)
                attempt_metadata.update(stats)
                if execution is not None:
                    execution.update(stats)
                if caught_exception is not None:
                    caught_exception.execution_metadata = dict(attempt_metadata)
                clear_netem(args)
        summary = run_with_f7_retry(
            trial_id, initial_seed, runner, output,
            max_attempts=2, test_fault=args.test_fault, dataset_class=args.dataset_class,
            is_warmup=bool(context and context["is_warmup"]), trial_context=context,
            reserved_retry_seed=reserved_retry
        )
        summaries.append(summary)
        print(json.dumps(summary, sort_keys=True), flush=True)
        if summary["failure_class"] in ("F2", "F6", "F7", "HARNESS_ERROR"):
            return 2
    return 0 if all(s["final_status"] == "PASS" for s in summaries) else 1


def cmd_self_test(args) -> int:
    faults = ("missing_client_duration", "invalid_client_tcp_info", "missing_server_bio")
    for fault in faults:
        output = Path(args.output_dir) / f"f7_{fault}.jsonl"
        if output.exists():
            output.unlink()
        counter = {"n": 0}
        def fake_attempt(attempt_no, seed):
            counter["n"] += 1
            good_client = {
                "role": "client", "status": "PASS", "handshake_duration_ns": 1000,
                "cpu_duration_ns": 200, "tcp_info_valid": True, "tcp_segs_in": 3,
                "tcp_segs_out": 3, "bio_read_bytes": 500, "bio_written_bytes": 600,
            }
            good_server = {
                "role": "server", "status": "PASS", "group_verified": 1,
                "handshake_duration_ns": 900, "cpu_duration_ns": 180, "tcp_info_valid": True,
                "tcp_segs_in": 3, "tcp_segs_out": 3, "bio_read_bytes": 600, "bio_written_bytes": 500,
            }
            return good_client, good_server, {"failure_class": None, "seed": seed}
        result = run_with_f7_retry(
            f"F7-SELFTEST-{fault}", 1234567, fake_attempt, output,
            max_attempts=2, test_fault=fault
        )
        rows = [json.loads(x) for x in output.read_text().splitlines()]
        assert len(rows) == 2, (fault, len(rows))
        assert rows[0]["failure_class"] == "F7" and rows[0]["attempt_status"] == "INVALID"
        assert rows[1]["failure_class"] is None and rows[1]["attempt_status"] == "PASS"
        assert rows[0]["seed"] != rows[1]["seed"]
        assert rows[0]["fault_injection"] is True and rows[1]["fault_injection"] is False
        print(f"F7_CASE={fault} ATTEMPTS=2 FRESH_SEED=PASS FIRST=F7 SECOND=PASS")
    print("F7_SELF_TEST_RESULT=PASS")
    return 0


def build_parser():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="run actual single-handshake TLS trials")
    r.add_argument("--binary", required=True)
    r.add_argument("--output", required=True)
    r.add_argument("--cert", required=True)
    r.add_argument("--key", required=True)
    r.add_argument("--ca", required=True)
    r.add_argument("--hostname", default="probe.test")
    r.add_argument("--client-cpu", type=int)
    r.add_argument("--server-cpu", type=int)
    r.add_argument("--server-ns", default="pqc-server")
    r.add_argument("--client-ns", default="pqc-client")
    r.add_argument("--server-ip", default="10.200.1.2")
    r.add_argument("--client-dev", default="veth-c")
    r.add_argument("--server-dev", default="veth-s")
    r.add_argument("--tc-binary", default=str(Path.home() / "pqc-tls-project/sources/iproute2-7.3.0/iproute2-7.3.0/tc/tc"))
    r.add_argument("--sudo-command", default="sudo")
    r.add_argument("--policy", choices=POLICIES, default="P0")
    r.add_argument("--migration", choices=MIGRATIONS, default="M0")
    r.add_argument("--mode", choices=MODES, required=True)
    r.add_argument("--loss", type=float, default=0.0)
    r.add_argument("--rtt-ms", type=float, default=0.0)
    r.add_argument("--n-segments", type=int, nargs=3, default=[4, 5, 5])
    r.add_argument("--trials", type=int, default=1)
    r.add_argument("--schedule-seed", type=int, default=20261209)
    r.add_argument("--port-base", type=int, default=45400)
    r.add_argument("--process-timeout", type=float, default=15.0)
    r.add_argument("--openssl-build", default="OpenSSL-3.5.9")
    r.add_argument("--dataset-class", choices=("compliance", "pilot", "decision_surface", "capability", "confirmatory_primary", "confirmatory_supp"), default="compliance", help="defaults to compliance; confirmatory classes must be explicitly selected")
    r.add_argument("--test-fault", choices=("missing_client_duration", "invalid_client_tcp_info", "missing_server_bio"), default=None, help="COMPLIANCE-ONLY validation-boundary fault injection; first attempt only")
    r.set_defaults(func=cmd_run)
    t = sub.add_parser("self-test", help="compliance-only F7 retry fault injection")
    t.add_argument("--output-dir", default="logs/f7_selftest")
    t.set_defaults(func=cmd_self_test)
    return p


def main():
    args = build_parser().parse_args()
    try:
        return args.func(args)
    except Exception as exc:
        print(f"RUNNER_ERROR={type(exc).__name__}:{exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
