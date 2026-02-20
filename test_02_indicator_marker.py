import unittest
from ransomware_detector import indicator_reason

class TestIndicatorMarker(unittest.TestCase):
    def test_indicator_marker(self):
        sus, why = indicator_reason("photo.jpg.id-123.txt")  
        self.assertTrue(sus)
        self.assertIn("marker=", why)

if __name__ == "__main__":
    unittest.main(verbosity=2)