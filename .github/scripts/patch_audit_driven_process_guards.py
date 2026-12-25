from pathlib import Path
import os

os.chdir(os.environ.get("PCG_SOURCE", "."))

# The audit showed three app-cache labels whose executable names do not match
# their display names, plus Windows thumbnail databases needing Explorer closed.
app = Path("core/app_cleanup.py")
s = app.read_text(encoding="utf-8")
needle = '    "firefox cache": {"firefox"},\n'
addition = '''    "firefox cache": {"firefox"},
    "overwolf cache": {"overwolf", "overwolfbrowser", "overwolfhelper"},
    "riot client cache": {"riotclientservices", "riotclientux", "riotclientuxrender",
                          "leagueclient", "leagueclientux", "leagueclientuxrender"},
    "telegram desktop cache": {"telegram", "telegramdesktop"},
    "windows thumbnail cache": {"explorer"},
'''
if '"windows thumbnail cache": {"explorer"}' not in s:
    if needle not in s:
        raise SystemExit("Known process map insertion point missing")
    s = s.replace(needle, addition, 1)
app.write_text(s, encoding="utf-8")

# Telegram's tdata cache tree contains a binlog entry. Its role is not a
# disposable media-cache blob, so unknown binary-log state must remain protected.
intel = Path("core/intelligence.py")
s = intel.read_text(encoding="utf-8")
needle = 'name in {"lock", "current", "log", "log.old", "singletonlock",\n'
replacement = 'name in {"lock", "current", "log", "log.old", "binlog", "singletonlock",\n'
if '"binlog"' not in s:
    if needle not in s:
        raise SystemExit("Database control-name insertion point missing")
    s = s.replace(needle, replacement, 1)
intel.write_text(s, encoding="utf-8")

# The legacy single-file thumbnail test must model Explorer being closed;
# the real Windows runner has explorer.exe running in its interactive session.
deep = Path("tests/test_cleaner_deep.py")
ds = deep.read_text(encoding="utf-8")
old = '''            with patch.object(cleaner,'_candidate_roots',return_value=[(thumb,'Windows thumbnail cache')]), \\
                 patch.object(cleaner,'_move_to_recycle_bin',side_effect=lambda path: path.unlink()):
'''
new = '''            with patch.object(cleaner,'_candidate_roots',return_value=[(thumb,'Windows thumbnail cache')]), \\
                 patch("core.app_cleanup.get_running_process_names", return_value=set()), \\
                 patch.object(cleaner,'_move_to_recycle_bin',side_effect=lambda path: path.unlink()):
'''
if old in ds:
    ds = ds.replace(old, new, 1)
elif 'return_value=set()' not in ds:
    raise SystemExit("Thumbnail test fixture insertion point missing")
deep.write_text(ds, encoding="utf-8")

# Regression tests derived from the v0.9.52 audit.
tests = Path("tests/test_app_cleanup.py")
s = tests.read_text(encoding="utf-8")
s += '''

class AuditDrivenProcessGuardTests(unittest.TestCase):
    def test_audit_discovered_applications_have_real_executable_aliases(self):
        from core.app_cleanup import is_application_running
        self.assertTrue(is_application_running("Overwolf cache", {"overwolfbrowser"}))
        self.assertTrue(is_application_running("Riot Client cache", {"riotclientservices"}))
        self.assertTrue(is_application_running("Telegram Desktop cache", {"telegram"}))
        self.assertTrue(is_application_running("Windows thumbnail cache", {"explorer"}))
        self.assertFalse(is_application_running("Overwolf cache", {"chrome"}))
        self.assertFalse(is_application_running("Riot Client cache", {"steam"}))
'''
tests.write_text(s, encoding="utf-8")

tests = Path("tests/test_intelligence.py")
s = tests.read_text(encoding="utf-8")
s += '''

class BinaryLogProtectionTests(unittest.TestCase):
    def test_binlog_is_protected_even_inside_a_named_cache_directory(self):
        result = classify_cleanup_file(
            r"C:\\Users\\Test\\AppData\\Roaming\\Telegram Desktop\\tdata\\user_data\\cache\\0\\binlog",
            4096, 720, "Telegram Desktop cache")
        self.assertFalse(result["selectable"])
        self.assertEqual(result["risk"], "Protected")
        self.assertIn("database", result["reason"].casefold())
'''
tests.write_text(s, encoding="utf-8")

tests = Path("tests/test_cleaner_safety.py")
s = tests.read_text(encoding="utf-8")
s += '''

class ThumbnailCacheProcessGuardTests(unittest.TestCase):
    def test_thumbnail_cache_deletion_is_blocked_while_explorer_runs(self):
        from core import cleaner
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Explorer"
            root.mkdir()
            target = root / "thumbcache_32.db"
            target.write_bytes(b"thumbnail database")
            old = time.time() - 72 * 3600
            os.utime(target, (old, old))
            entry = self._candidate(target) if hasattr(self, "_candidate") else {
                "path": str(target),
                "identity": cleaner._file_identity(target.stat(follow_symlinks=False)),
            }
            with patch.object(cleaner, "_candidate_roots",
                              return_value=[(root, "Windows thumbnail cache")]), \\
                 patch("core.app_cleanup.get_running_process_names", return_value={"explorer"}), \\
                 patch.object(cleaner, "_append_cleanup_audit", return_value=True), \\
                 patch.object(cleaner, "_move_to_recycle_bin") as move:
                result = cleaner.delete_selected([entry], min_age_hours=24)
            self.assertFalse(result[0][1])
            self.assertIn("Related application is running", result[0][2])
            move.assert_not_called()
'''
tests.write_text(s, encoding="utf-8")
