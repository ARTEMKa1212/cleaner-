from pathlib import Path

root = Path("project/pg_review/PC_Guardian")

intel = root / "core/intelligence.py"
s = intel.read_text(encoding="utf-8")
marker = '    if name in browser_sensitive_names:\n'
insert = '''    database_state_directory = any(marker in normal_path for marker in (
        "/leveldb/", "/indexeddb/", "/safe browsing network/",
    ))
    if name in browser_sensitive_names or name == "safe browsing cookies" or name == "networkdatamigrated" or database_state_directory:
        return {"risk": "Protected", "reason": "Browser/application database state or Safe Browsing profile data. LevelDB and IndexedDB directories contain live database records, logs and control files; PC Guardian never offers their contents for routine cleanup.", "selectable": False}
'''
if marker not in s:
    raise SystemExit("Classifier sensitive-browser-name gate not found")
if "database_state_directory = any(marker in normal_path" not in s:
    s = s.replace(marker, insert + marker, 1)
    old = '''    if name in browser_sensitive_names:
        return {"risk": "Protected", "reason": "Sensitive browser or embedded-application profile data (cookies, credentials, preferences, browsing history, trust tokens, or reporting state). PC Guardian never offers profile data for routine cleanup.", "selectable": False}
'''
    if old not in s:
        raise SystemExit("Classifier sensitive-name return block not found")
    s = s.replace(old, "", 1)
intel.write_text(s, encoding="utf-8")

cleaner = root / "core/cleaner.py"
s = cleaner.read_text(encoding="utf-8")
marker = '    if name in browser_sensitive_names:\n'
insert = '''    database_state_directory = any(marker in normal for marker in (
        "/leveldb/", "/indexeddb/", "/safe browsing network/",
    ))
    if name in browser_sensitive_names or name == "safe browsing cookies" or name == "networkdatamigrated" or database_state_directory:
        return True
'''
if marker not in s:
    raise SystemExit("Deletion-time sensitive-browser-name gate not found")
if "database_state_directory = any(marker in normal" not in s:
    s = s.replace(marker, insert, 1)
    old = '''    if name in browser_sensitive_names:
        return True
'''
    if old not in s:
        raise SystemExit("Deletion-time sensitive-name return block not found")
    s = s.replace(old, "", 1)
cleaner.write_text(s, encoding="utf-8")

tests = root / "tests/test_cleaner_safety.py"
t = tests.read_text(encoding="utf-8")
if "class BrowserDatabaseDirectoryProtectionTests" not in t:
    if "import unittest" not in t:
        t = "import unittest\n" + t
    if "from pathlib import Path" not in t:
        t = "from pathlib import Path\n" + t
    t += r'''

class BrowserDatabaseDirectoryProtectionTests(unittest.TestCase):
    def test_leveldb_and_indexeddb_log_files_are_protected(self):
        from core.intelligence import classify_cleanup_file
        cases = [
            r"C:\Users\Test\AppData\Local\Steam\htmlcache\Default\WebStorage\3\IndexedDB\indexeddb.leveldb\000003.log",
            r"C:\Users\Test\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\Local Storage\leveldb\000003.log",
        ]
        for path in cases:
            with self.subTest(path=path):
                result = classify_cleanup_file(path, 4096, 720)
                self.assertFalse(result["selectable"])
                self.assertEqual(result["risk"], "Protected")
                self.assertIn("database state", result["reason"].casefold())

    def test_safe_browsing_profile_files_are_protected(self):
        from core.intelligence import classify_cleanup_file
        cases = [
            r"C:\Users\Test\AppData\Local\Steam\htmlcache\Default\Safe Browsing Network\Safe Browsing Cookies",
            r"C:\Users\Test\AppData\Local\Steam\htmlcache\Default\Safe Browsing Network\NetworkDataMigrated",
        ]
        for path in cases:
            with self.subTest(path=path):
                result = classify_cleanup_file(path, 4096, 720)
                self.assertFalse(result["selectable"])
                self.assertEqual(result["risk"], "Protected")

    def test_database_state_files_are_blocked_again_at_deletion(self):
        from core.cleaner import _cleanup_type_is_blocked
        cases = [
            r"C:\Users\Test\AppData\Local\Steam\htmlcache\Default\WebStorage\3\IndexedDB\indexeddb.leveldb\000003.log",
            r"C:\Users\Test\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\Local Storage\leveldb\000003.log",
            r"C:\Users\Test\AppData\Local\Steam\htmlcache\Default\Safe Browsing Network\Safe Browsing Cookies",
            r"C:\Users\Test\AppData\Local\Steam\htmlcache\Default\Safe Browsing Network\NetworkDataMigrated",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertTrue(_cleanup_type_is_blocked(Path(path)))
'''
    tests.write_text(t, encoding="utf-8")

version = root / "VERSION"
v = version.read_text(encoding="utf-8")
if "0.9.48" not in v:
    raise SystemExit("Expected v0.9.48 VERSION marker was not found")
version.write_text(v.replace("0.9.48", "0.9.49"), encoding="utf-8")

installer = root / "installer.iss"
s = installer.read_text(encoding="utf-8")
if "0.9.48" not in s:
    raise SystemExit("Expected v0.9.48 installer version marker was not found")
installer.write_text(s.replace("0.9.48", "0.9.49"), encoding="utf-8")

smoke = root / "scripts/windows_release_smoke.ps1"
s = smoke.read_text(encoding="utf-8")
if "PC_Guardian_Setup_0.9.48.exe" not in s:
    raise SystemExit("Expected v0.9.48 installer smoke-test marker was not found")
smoke.write_text(s.replace("PC_Guardian_Setup_0.9.48.exe", "PC_Guardian_Setup_0.9.49.exe"), encoding="utf-8")

progress = root / "DEVELOPMENT_PROGRESS.md"
progress.write_text(progress.read_text(encoding="utf-8") + """

## v0.9.49 — Browser database-state directory protection
- Protect every file inside LevelDB, IndexedDB and Chromium Safe Browsing Network directories, including numbered .log files and unrecognised database sidecars.
- Explicitly protect Steam Safe Browsing Cookies and NetworkDataMigrated profile state.
- Apply the same checks during candidate classification and immediately before Recycle Bin operations.
- Added regression tests using the exact Steam/Epic path patterns found in the v0.9.48 user audit.
""", encoding="utf-8")

notes = root / "RELEASE_NOTES_v0.9.49.md"
notes.write_text("""# PC Guardian v0.9.49 — Browser database-state protection

- LevelDB and IndexedDB directories are now protected as a whole. Numbered .log files, records and control files are not classified as ordinary cache.
- Chromium Safe Browsing Network data, including Steam's Safe Browsing Cookies and NetworkDataMigrated files, is protected.
- Classification and deletion-time checks enforce the same rule.
- Added regression tests for the exact path patterns found in the v0.9.48 cleanup audit.
""", encoding="utf-8")

print("Applied v0.9.49 browser database-state directory protection.")
