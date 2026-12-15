"""Controller adapter preparation. Existing controller authorization remains mandatory."""
import copy
import hashlib
from pathlib import Path
from campaign_executor import strict_json
import experiment_controller as controller

def make_provider(args, directory, binding, *, primary_guard=None):
    args = copy.deepcopy(args)
    binding = copy.deepcopy(binding)
    directory = Path(directory).resolve()
    if args.trials != 1 or args.test_fault is not None:
        raise ValueError("single trial without fault injection required")
    if args.client_cpu != binding["client_cpu"] or args.server_cpu != binding["server_cpu"]:
        raise ValueError("provider affinity mismatch")
    if args.process_timeout != 15:
        raise ValueError("expected 15-second deadline")
    if not directory.is_dir():
        raise ValueError("campaign directory must already exist")
    def verify_inputs():
        for role, field in (("binary", "binary"), ("cert", "cert"), ("ca", "ca"), ("tc_binary", "tc_binary")):
            path = Path(getattr(args, field)).resolve(strict=True)
            if hashlib.sha256(path.read_bytes()).hexdigest() != binding[role + "_sha256"]:
                raise ValueError("provider fingerprint mismatch: " + role)
            if role == "tc_binary" and str(path) != binding["tc_binary"]:
                raise ValueError("provider tc path mismatch")
        if args.openssl_build != binding["openssl_build"]:
            raise ValueError("provider OpenSSL label mismatch")
    verify_inputs()
    def provider(row, retry):
        verify_inputs()
        a = copy.deepcopy(args)
        if type(row["trial_id"]) is not int or row["trial_id"] < 1:
            raise ValueError("invalid trial identifier")
        a.dataset_class = "confirmatory_primary"
        a.policy, a.migration = row["policy"], row["migration"]
        a.mode, a.loss, a.rtt_ms = row["mode"], row["loss"], row["rtt_ms"]
        a.n_segments = [4, 5, 5]
        a.trial_context = copy.deepcopy(row)
        a.reserved_retry_seed = retry
        a.environment_sha256 = binding["environment_sha256"]
        a.output = str(directory / f'trial-{row["trial_id"]:08d}.jsonl')
        if Path(a.output).exists():
            raise FileExistsError(a.output)
        rc = (controller.cmd_run(a) if primary_guard is None else
              controller.cmd_run(a, primary_guard=primary_guard))
        records = [strict_json(line) for line in Path(a.output).read_bytes().splitlines()]
        return rc, records
    return provider
