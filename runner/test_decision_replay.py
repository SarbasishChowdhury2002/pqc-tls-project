import unittest
import hashlib
import json
from itertools import product
from decision_replay import replay, validate_success, validate_seal

class ReplayTests(unittest.TestCase):
    def test_exhaustive(self):
        for policy, migration, mode, supported, immediate, p, n in product(
            range(3), range(3), range(5), range(8), range(8),
            (0.0, 0.01, 0.99), ((4,5,5),(5,4,3),(4,4,4))):
            if immediate & ~supported:
                continue
            d = dict(policy=policy,migration=migration,mode=mode,
                     supported=supported,immediate=immediate,
                     loss_probability=p,n_segments=n)
            mask = supported & (7,6,4)[policy] & (7,6,4)[migration]
            remaining = [c for c in (2,1,0) if mask & (1<<c)]
            expected = []
            if mode < 3:
                expected = [mode] if mode in remaining else []
            else:
                while remaining:
                    candidates = remaining
                    if mode == 4 and p:
                        minimum = min(n[c] for c in remaining)
                        candidates = [c for c in remaining if n[c] == minimum]
                    preferred = [c for c in candidates if immediate & (1<<c)]
                    c = max(preferred or candidates)
                    expected.append(c)
                    remaining.remove(c)
            self.assertEqual(replay(d), (mask, expected))

    def test_corruption(self):
        d = dict(policy=0,migration=0,mode=4,supported=7,immediate=7,
                 loss_probability=.01,n_segments=[4,5,5],valid=7,
                 ranked=[0,2,1],alternative_count=0,failed=0)
        row = dict(server=dict(decision=d,selected_config=0,
                   group_verified=1,group="X25519"),client=dict(group="X25519"))
        validate_success(row)
        for key, bad in (("valid",6),("ranked",[2,1,0]),("alternative_count",1),
                         ("failed",1),("loss_probability",float("nan"))):
            old = d[key]
            d[key] = bad
            with self.assertRaises(ValueError):
                validate_success(row)
            d[key] = old
        row["client"]["group"] = "MLKEM768"
        with self.assertRaises(ValueError):
            validate_success(row)

    def test_seal_integrity(self):
        d = dict(policy=0, migration=0, mode=4, supported=7,
                 immediate_raw=7, immediate=7, valid=7,
                 loss_probability=.01, n_segments=[4,5,5],
                 ranked_count=3, ranked_slots=[0,2,1],
                 selected_config=0, parse_status=0, callback_result=1,
                 failed=0, alternative_count=0,
                 client_hello=dict(supported_ids=[29,4588,513],
                                  key_shares=[[29,32],[4588,1216],[513,1184]]))
        def seal(obj):
            raw = json.dumps(obj)
            return dict(first_decision_json=raw,
                        first_decision_sha256=hashlib.sha256(raw.encode()).hexdigest())
        server = seal(d)
        self.assertEqual(validate_seal(server), d)
        server["first_decision_json"] += " "
        with self.assertRaises(ValueError):
            validate_seal(server)
        for key, value in (("supported",6),("immediate_raw",3),
                           ("valid",6),("ranked_slots",[2,1,0]),
                           ("selected_config",2),("callback_result",0)):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    validate_seal(seal(dict(d, **{key:value})))
        with self.assertRaises(KeyError):
            validate_success(dict(server={}, client={}), require_seal=True)

if __name__ == "__main__":
    unittest.main()
