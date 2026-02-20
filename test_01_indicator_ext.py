import unittest
from ransomware_detector import indicator_reason

class TestIndicatorExtension(unittest.TestCase):
    def test_indicator_extension(self):
        sus, why = indicator_reason("a.locked")
        self.assertTrue(sus)
        self.assertIn("extension=.locked", why)

if __name__ == "__main__":
    unittest.main(verbosity=2)