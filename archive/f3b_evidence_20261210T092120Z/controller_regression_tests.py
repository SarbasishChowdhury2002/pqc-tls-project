import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

MODULE_PATH = Path(__file__).with_name("experiment_controller_f3b_patched.py")
spec = importlib.util.spec_from_file_location("controller_f3b", MODULE_PATH)
controller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(controller)


class FakeStdout:
    def fileno(self):
        return 77


class FakeProcess:
    def __init__(self, role):
        self.role = role
        self.stdout = FakeStdout() if role == "server" else None
        self.returncode = None
        self.killed = False
        self.communicate_timeout = None
        self.communicate_timeouts = []

    def poll(self):
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9

    def communicate(self, timeout=None):
        self.communicate_timeout = timeout
        self.communicate_timeouts.append(timeout)
        if self.role == "client" and timeout is not None:
            raise subprocess.TimeoutExpired("fake-client", timeout,
                                            output=b"client partial",
                                            stderr=b"client timeout diagnostic")
        if self.role == "client":
            return b"client partial final", b"client stderr final"
        return b"server callback reached; partial server output", b"server stderr final"


class F3bControllerTests(unittest.TestCase):
    def test_one_shared_deadline_and_diagnostic_preservation(self):
        server = FakeProcess("server")
        client = FakeProcess("client")
        args = SimpleNamespace(
            binary="/tmp/experiment_trial", server_ns="pqc-server",
            client_ns="pqc-client", server_ip="10.200.1.2",
            cert="/tmp/cert.pem", key="/tmp/key.pem", ca="/tmp/ca.pem",
            hostname="probe.test", policy="P0", migration="M0", mode="B2",
            loss=0.0, n_segments=[4, 5, 5], sudo_command="sudo",
            process_timeout=1.0,
        )
        clock = iter([10.0, 10.1, 10.2, 11.3])
        with patch.object(controller.subprocess, "Popen",
                          side_effect=[server, client]), \
             patch.object(controller.select, "select",
                          return_value=([server.stdout], [], [])), \
             patch.object(controller.os, "read",
                          side_effect=[b"R", b"E", b"A", b"D", b"Y", b"\n"]), \
             patch.object(controller.time, "monotonic",
                          side_effect=lambda: next(clock)):
            client_obj, server_obj, execution = controller.real_attempt(
                args, 45400, 1, 123
            )

        self.assertEqual(execution["failure_class"], "F3b")
        self.assertTrue(execution["client_timed_out"])
        self.assertTrue(execution["server_timed_out"])
        self.assertTrue(client.killed and server.killed)
        self.assertLessEqual(client.communicate_timeouts[0], args.process_timeout)
        self.assertIn("client partial final", execution["client_stdout_tail"])
        self.assertIn("server callback reached", execution["server_stdout_tail"])
        self.assertIn("server stderr final", execution["server_stderr_tail"])
        self.assertEqual(client_obj["_process_returncode"], -9)
        self.assertEqual(server_obj["_process_returncode"], -9)

    def test_f3b_is_not_retried_as_f7(self):
        calls = []
        def runner(attempt, seed):
            calls.append(attempt)
            return (
                {"role": "client", "status": "FAIL"},
                {"role": "server", "status": "FAIL"},
                {"failure_class": "F3b", "seed": seed},
            )
        with tempfile.TemporaryDirectory() as tmp:
            result = controller.run_with_f7_retry(
                "F3B-TEST", 123, runner, Path(tmp) / "telemetry.jsonl"
            )
        self.assertEqual(calls, [1])
        self.assertEqual(result["failure_class"], "F3b")
        self.assertEqual(result["attempts"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
