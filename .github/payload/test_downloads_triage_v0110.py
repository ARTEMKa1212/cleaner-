import os
import tempfile
import time
import unittest
from pathlib import Path

from core.storage import scan_storage


class DownloadsTriageTests(unittest.TestCase):
    def test_old_installers_archives_torrents_and_partial_downloads_are_flagged(self):
        with tempfile.TemporaryDirectory() as parent:
            downloads = Path(parent) / "Downloads"
            downloads.mkdir()
            names = ["setup.exe", "archive.zip", "seed.torrent", "unfinished.crdownload", "notes.txt", "recent.msi"]
            for name in names:
                (downloads / name).write_bytes(b"x" * 16)
            old = time.time() - 45 * 86400
            for name in names[:-1]:
                os.utime(downloads / name, (old, old))
            recent = time.time() - 2 * 86400
            os.utime(downloads / "recent.msi", (recent, recent))
            result = scan_storage([downloads], min_large_mb=512, max_files=100, hash_limit_mb=2)
        flagged = {Path(x["path"]).name: x["kind"] for x in result["downloads_review"]}
        self.assertEqual(flagged["setup.exe"], "Installer / disk image")
        self.assertEqual(flagged["archive.zip"], "Archive")
        self.assertEqual(flagged["seed.torrent"], "Torrent metadata")
        self.assertEqual(flagged["unfinished.crdownload"], "Incomplete download")
        self.assertNotIn("recent.msi", flagged)
        self.assertNotIn("notes.txt", flagged)

    def test_downloads_triage_is_read_only(self):
        with tempfile.TemporaryDirectory() as parent:
            downloads = Path(parent) / "Downloads"
            downloads.mkdir()
            item = downloads / "setup.exe"
            item.write_bytes(b"installer")
            old = time.time() - 45 * 86400
            os.utime(item, (old, old))
            before = item.read_bytes()
            scan_storage([downloads], max_files=100)
            self.assertEqual(item.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
