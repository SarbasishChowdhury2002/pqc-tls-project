"""Controller adapter preparation. Existing controller authorization remains mandatory."""
import copy
from pathlib import Path
from campaign_executor import strict_json
import experiment_controller as controller

def make_provider(args, directory, binding):
    directory = Path(directory)
    if args.trials != 1 or args.test_fault is not None:
        raise ValueError("single trial without fault injection required")
    if args.client_cpu != binding["client_cpu"] or args.server_cpu != binding["server_cpu"]:
        raise ValueError("provider affinity mismatch")
    if args.process_timeout != 15:
        raise ValueError("expected 15-second deadline")
    if not directory.is_dir():
        raise ValueError("campaign directory must already exist")
    def provider(row, retry):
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
        rc = controller.cmd_run(a)
        records = [strict_json(line) for line in Path(a.output).read_bytes().splitlines()]
        return rc, records
    return provider
