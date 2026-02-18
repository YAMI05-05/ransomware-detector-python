import unittest
from ransomware_detector_compact import indicator_reason, Burst

class TestRansomwareDetector(unittest.TestCase):

    def test_indicator_extension(self):
        result, reason = indicator_reason("file.locked")
        self.assertTrue(result)

    def test_indicator_marker(self):
        result, reason = indicator_reason("photo.id-123.lockbit")
        self.assertTrue(result)

    def test_indicator_normal_file(self):
        result, reason = indicator_reason("normal_file.txt")
        self.assertFalse(result)

    def test_burst_detection(self):
        burst = Burst(window_s=2, thr_events=3, thr_renames=2)
        for _ in range(3):
            ec, rc = burst.add("event")
        alert, msg = burst.alert(ec, rc)
        self.assertTrue(alert)

if __name__ == "__main__":
    unittest.main()
