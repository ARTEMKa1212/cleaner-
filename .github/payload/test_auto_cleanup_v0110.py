import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from core.intelligence import is_automatic_cleanup_candidate
import core.cleaner as cleaner


class AutomaticCleanupClassificationTests(unittest.TestCase):
    def test_old_temp_file_is_eligible(self):
        self.assertTrue(is_automatic_cleanup_candidate(r"C:\Users\User\AppData\Local\Temp\old.tmp", 1024, 200, "Temporary files"))

    def test_recent_temp_file_is_not_eligible(self):
        self.assertFalse(is_automatic_cleanup_candidate(r"C:\Users\User\AppData\Local\Temp\new.tmp", 1024, 30, "Temporary files"))

    def test_old_log_is_not_eligible(self):
        self.assertFalse(is_automatic_cleanup_candidate(r"C:\Users\User\AppData\Local\Temp\app.log", 1024, 400, "Temporary files"))

    def test_old_application_cache_is_not_eligible(self):
        self.assertFalse(is_automatic_cleanup_candidate(r"C:\Users\User\AppData\Local\Google\Chrome\User Data\Default\Cache\data_1", 1024, 400, "Chrome cache"))

    def test_old_thumbnail_database_is_eligible(self):
        self.assertTrue(is_automatic_cleanup_candidate(r"C:\Users\User\AppData\Local\Microsoft\Windows\Explorer\thumbcache_96.db", 1024, 200, "Windows thumbnail cache"))

    def test_empty_file_is_not_eligible(self):
        self.assertFalse(is_automatic_cleanup_candidate(r"C:\Temp\empty.tmp", 0, 400, "Temporary files"))


class AutomaticCleanupScanAndDeletionTests(unittest.TestCase):
    def test_scan_marks_only_strict_candidates(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            old_tmp = root / "old.tmp"
            old_log = root / "old.log"
            old_tmp.write_bytes(b"temporary")
            old_log.write_bytes(b"log")
            old_time = time.time() - 10 * 86400
            os.utime(old_tmp, (old_time, old_time))
            os.utime(old_log, (old_time, old_time))
            with patch.object(cleaner, "_candidate_roots", return_value=[(root, "Temporary files")]):
                rows, _total, meta = cleaner.find_cleanup_candidates(return_meta=True)
        flags = {Path(row["path"]).name: row.get("auto_clean", False) for row in rows}
        self.assertTrue(flags["old.tmp"])
        self.assertFalse(flags["old.log"])
        self.assertEqual(meta["auto_clean_candidates"], 1)

    def test_auto_only_deletion_rechecks_strict_rule(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target = root / "old.cache"
            target.write_bytes(b"not approved for automatic deletion")
            old_time = time.time() - 10 * 86400
            os.utime(target, (old_time, old_time))
            st = target.stat()
            entry = {"path": str(target), "identity": cleaner._file_identity(st), "auto_only": True}
            with patch.object(cleaner, "_candidate_roots", return_value=[(root, "Temporary files")]), \
                 patch.object(cleaner, "_move_to_recycle_bin") as move:
                result = cleaner.delete_selected([entry])
        move.assert_not_called()
        self.assertFalse(result[0][1])
        self.assertIn("automatic-clean criteria", result[0][2])


if __name__ == "__main__":
    unittest.main()
