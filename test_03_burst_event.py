import unittest
from ransomware_detector import Burst

class TestBurstEvent(unittest.TestCase):
    def test_burst_event_threshold(self):
        b = Burst(window_s=5, thr_events=3, thr_renames=999)
        ec = rc = 0
        for _ in range(3):
            ec, rc = b.add("event")
        ok, msg = b.alert(ec, rc)
        self.assertTrue(ok)
        self.assertIn("BURST", msg)

if __name__ == "__main__":
    unittest.main(verbosity=2)