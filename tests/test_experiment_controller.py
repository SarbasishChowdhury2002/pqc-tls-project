import json
import tempfile
import unittest
from pathlib import Path
from runner.experiment_controller import (run_with_f7_retry, validate_measurements, derive_netem_seeds, configure_netem)


def good_records():
    client = {
        "role": "client", "status": "PASS", "handshake_duration_ns": 1200,
        "cpu_duration_ns": 300, "tcp_info_valid": True, "tcp_segs_in": 4,
        "tcp_segs_out": 4, "bio_read_bytes": 600, "bio_written_bytes": 700,
    }
    server = {
        "role": "server", "status": "PASS", "group_verified": 1,
        "handshake_duration_ns": 1100, "cpu_duration_ns": 250,
        "tcp_info_valid": True, "tcp_segs_in": 4, "tcp_segs_out": 4,
        "bio_read_bytes": 700, "bio_written_bytes": 600,
    }
    return client, server


class F7RetryTests(unittest.TestCase):
    def test_valid_measurements(self):
        c, s = good_records()
        self.assertEqual(validate_measurements(c, s), [])

    def test_each_fault_preserves_attempt_and_retries_fresh_seed(self):
        for fault in ("missing_client_duration", "invalid_client_tcp_info", "missing_server_bio"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as td:
                path = Path(td) / "events.jsonl"
                def fake(attempt_no, seed):
                    c, s = good_records()
                    return c, s, {"failure_class": None}
                result = run_with_f7_retry("trial-1", 8888, fake, path, test_fault=fault)
                rows = [json.loads(line) for line in path.read_text().splitlines()]
                self.assertEqual(result["attempts"], 2)
                self.assertEqual(len(rows), 2)
                self.assertEqual(rows[0]["failure_class"], "F7")
                self.assertEqual(rows[0]["attempt_status"], "INVALID")
                self.assertEqual(rows[1]["failure_class"], None)
                self.assertEqual(rows[1]["attempt_status"], "PASS")
                self.assertNotEqual(rows[0]["seed"], rows[1]["seed"])
                self.assertTrue(rows[0]["fault_injection"])
                self.assertFalse(rows[1]["fault_injection"])


    def test_runner_exception_is_not_misclassified_as_f7(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "events.jsonl"
            def broken(attempt_no, seed):
                raise RuntimeError("synthetic process startup failure")
            result = run_with_f7_retry("trial-3", 111, broken, path)
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["failure_class"], "HARNESS_ERROR")
            self.assertEqual(rows[0]["attempt_status"], "INVALID")
            self.assertEqual(result["attempts"], 1)

    def test_missing_measurement_record_is_f7_and_retries(self):
        from runner.experiment_controller import MeasurementRecordError
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "events.jsonl"
            def missing_once(attempt_no, seed):
                if attempt_no == 1:
                    raise MeasurementRecordError("synthetic missing JSON result")
                return good_records()[0], good_records()[1], {"failure_class": None}
            result = run_with_f7_retry("trial-4", 222, missing_once, path)
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["failure_class"], "F7")
            self.assertEqual(rows[1]["attempt_status"], "PASS")
            self.assertNotEqual(rows[0]["seed"], rows[1]["seed"])

    def test_dataset_defaults_to_compliance_not_confirmatory(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "events.jsonl"
            c, s = good_records()
            run_with_f7_retry("trial-5", 333, lambda a, seed: (c, s, {"failure_class": None}), path)
            row = json.loads(path.read_text().splitlines()[0])
            self.assertEqual(row["dataset_class"], "compliance")

    def test_tls_failure_is_not_relabelled_f7_when_measurements_valid(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "events.jsonl"
            def fake(attempt_no, seed):
                c, s = good_records()
                c["status"] = "FAIL"
                s["status"] = "FAIL"
                return c, s, {"failure_class": "F3a"}
            result = run_with_f7_retry("trial-2", 999, fake, path)
            row = json.loads(path.read_text().splitlines()[0])
            self.assertEqual(result["attempts"], 1)
            self.assertEqual(row["failure_class"], "F3a")
            self.assertEqual(row["attempt_status"], "FAIL")


    def test_directional_netem_seeds_are_stable_distinct_and_64_bit(self):
        a = derive_netem_seeds(123456789)
        b = derive_netem_seeds(123456789)
        c = derive_netem_seeds(123456790)
        self.assertEqual(a, b)
        self.assertNotEqual(a[0], a[1])
        self.assertNotEqual(a, c)
        self.assertTrue(all(0 < x < 2**64 for x in a + c))

    def test_attempt_telemetry_records_directional_netem_seed_provenance(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "events.jsonl"
            c, s = good_records()
            client_seed, server_seed = derive_netem_seeds(777)
            execution = {
                "failure_class": None,
                "netem_client_seed": client_seed,
                "netem_server_seed": server_seed,
                "netem_client_qdisc_readback": f"qdisc netem root seed {client_seed}",
                "netem_server_qdisc_readback": f"qdisc netem root seed {server_seed}",
            }
            run_with_f7_retry("trial-seeds", 777, lambda a, seed: (c, s, execution), path)
            row = json.loads(path.read_text().splitlines()[0])
            self.assertEqual(row["netem_client_seed"], client_seed)
            self.assertEqual(row["netem_server_seed"], server_seed)
            self.assertIn(str(client_seed), row["netem_client_qdisc_readback"])
            self.assertIn(str(server_seed), row["netem_server_qdisc_readback"])
            self.assertIn("directional_netem_PRNG_seeds", row["seed_semantics"])

    def test_netem_configuration_uses_private_tc_and_checks_both_readbacks(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        args = SimpleNamespace(
            rtt_ms=20.0, client_ns="pqc-client", server_ns="pqc-server",
            client_dev="veth-c", server_dev="veth-s", tc_binary="/opt/tc/tc",
            sudo_command="sudo",
        )
        client_seed, server_seed = derive_netem_seeds(9876)
        calls = []
        def fake_run(command, **kwargs):
            calls.append(command)
            if "show" in command:
                seed = client_seed if "pqc-client" in command else server_seed
                class Result:
                    stdout = f"qdisc netem 8001: root refcnt 2 limit 1000 loss 1% seed {seed}\n"
                return Result()
            class Result:
                stdout = ""
            return Result()
        with patch("runner.experiment_controller.subprocess.run", side_effect=fake_run):
            result = configure_netem(args, 0.01, client_seed, server_seed)
        self.assertEqual(result["client_seed"], client_seed)
        self.assertEqual(result["server_seed"], server_seed)
        self.assertTrue(any("/opt/tc/tc" in x for x in calls))
        self.assertEqual(sum("show" in x for x in calls), 2)
        self.assertTrue(any("pqc-client" in x and str(client_seed) in x for x in calls))
        self.assertTrue(any("pqc-server" in x and str(server_seed) in x for x in calls))


if __name__ == "__main__":
    unittest.main(verbosity=2)
