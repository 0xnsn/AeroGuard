"""Unit tests for the AeroGuard rule engine.

Some detections cannot be produced live in our single-host NAT setup: a
replayed packet always arrives from a different endpoint, so R2 fires
instead of R3. These tests exercise those rules directly by feeding
crafted decoded messages into the engine.
"""
import pathlib
import unittest

from src.detection.allowlist import Allowlist
from src.detection.rules import RuleEngine


FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "allowlist.test.yaml"


def msg(**over):
    """Build a decoded-message dict with sensible defaults; override per test."""
    m = {
        "ts": 100.0, "frame_no": 1, "flight_id": "unit_test",
        "direction": "to_px4",
        "src_ip": "172.20.144.1", "src_port": 18570,
        "dst_ip": "172.20.148.93", "dst_port": 18570,
        "mav_version": 2, "sysid": 255, "compid": 190,
        "seq": 0, "msgid": 0, "msg_type": "HEARTBEAT",
        "signed": False, "fields": {},
    }
    m.update(over)
    return m


def rules_fired(engine, messages):
    """Run messages through the engine and collect the rule names that fired."""
    fired = []
    for m in messages:
        for a in engine.process(m):
            fired.append(a["rule"])
    return fired


class RuleEngineTest(unittest.TestCase):
    def setUp(self):
        self.al = Allowlist(str(FIXTURE))

    def engine(self):
        return RuleEngine(self.al)

    def test_seq_duplicate_same_endpoint(self):
        """R3: the real GCS identity repeats a seq from the SAME endpoint.

        This is the signature of a compromised legitimate node or an
        in-path attacker re-injecting captured packets, which we cannot
        reproduce live on one host.
        """
        fired = rules_fired(self.engine(), [
            msg(seq=10, ts=100.0),
            msg(seq=10, ts=100.4, frame_no=2),  # same stream, duplicate seq
        ])
        self.assertIn("R3_seq_duplicate", fired)

    def test_seq_jump_same_endpoint(self):
        """R3: a large forward jump in seq on one stream."""
        fired = rules_fired(self.engine(), [
            msg(seq=10, ts=100.0),
            msg(seq=80, ts=100.4, frame_no=2),  # jump of 70 > SEQ_GAP_LIMIT
        ])
        self.assertIn("R3_seq_jump", fired)

    def test_normal_sequence_is_clean(self):
        """A normal, incrementing sequence raises nothing."""
        fired = rules_fired(self.engine(), [
            msg(seq=10, ts=100.0),
            msg(seq=11, ts=100.4, frame_no=2),
            msg(seq=12, ts=100.8, frame_no=3),
        ])
        self.assertEqual(fired, [])

    def test_session_reset_not_flagged(self):
        """A seq reset after a gap (GCS reconnect) is a new session, not replay."""
        fired = rules_fired(self.engine(), [
            msg(seq=200, ts=100.0),
            msg(seq=0, ts=102.5, frame_no=2),  # >2s gap: session reset
        ])
        self.assertNotIn("R3_seq_duplicate", fired)
        self.assertNotIn("R3_seq_jump", fired)

    def test_identity_spoof_wrong_endpoint(self):
        """R2: the GCS identity arriving from an endpoint it does not own."""
        fired = rules_fired(self.engine(), [
            msg(src_ip="172.20.148.93", src_port=40000),  # spoofed QGC
        ])
        self.assertIn("R2_identity_spoof", fired)

    def test_role_violation_companion_arm(self):
        """R4: an allowed companion (role-limited) tries to arm."""
        fired = rules_fired(self.engine(), [
            msg(sysid=1, compid=191, src_ip="172.20.148.93", src_port=50000,
                msg_type="COMMAND_LONG", fields={"command": 400, "param1": 1}),
        ])
        self.assertIn("R4_role_violation", fired)


if __name__ == "__main__":
    unittest.main()
