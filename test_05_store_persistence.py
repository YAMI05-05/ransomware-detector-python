import os
import sqlite3
import unittest
import tempfile
from ransomware_detector import Store

class TestStorePersistence(unittest.TestCase):
    def test_store_writes_csv_and_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            s = Store(tmp)
            s.write("2026-02-20 10:00:00", "INFO", "unit", "/tmp/a", "hello")

            # CSV should have header + 1 row
            with open(s.csv_path, "r", encoding="utf-8") as f:
                lines = f.read().strip().splitlines()
            self.assertEqual(len(lines), 2)

            # DB should have 1 row
            con = sqlite3.connect(s.db_path)
            cur = con.cursor()
            cur.execute("SELECT level, type, path, details FROM events")
            rows = cur.fetchall()
            con.close()

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0], ("INFO", "unit", "/tmp/a", "hello"))

if __name__ == "__main__":
    unittest.main(verbosity=2)