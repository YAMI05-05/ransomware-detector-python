import unittest
from ransomware_detector import Burst

class TestBurstRename(unittest.TestCase):
    def test_burst_rename_threshold(self):
        b = Burst(window_s=5, thr_events=999, thr_renames=2)
        ec, rc = b.add("rename")
        ec, rc = b.add("rename")
        ok, msg = b.alert(ec, rc)
        self.assertTrue(ok)
        self.assertIn("RENAME BURST", msg)

if __name__ == "__main__":
    unittest.main(verbosity=2)