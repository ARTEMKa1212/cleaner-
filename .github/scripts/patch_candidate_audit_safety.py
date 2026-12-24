from pathlib import Path
import re

root = Path("project/pg_review/PC_Guardian")

def edit(path, transform, label):
    p = root / path
    text = p.read_text(encoding="utf-8")
    updated = transform(text)
    if updated == text:
        raise SystemExit(f"{label}: no change made; source layout may have changed")
    p.write_text(updated, encoding="utf-8")

# Classification hardening. These checks run before ordinary extension/cache rules.
def patch_intelligence(text):
    marker = "    is_thumbnail_cache = name.startswith(\"thumbcache_\") and suffix == \".db\""
    if marker not in text:
        raise SystemExit("Could not find cleanup classifier insertion point")
    block = r'''    # Database sidecars and control files are not disposable browser cache.
    # This includes Chromium/Steam/Electron profile databases and SQLite/LevelDB.
    browser_profile_markers = (
        "/steam/htmlcache/", "/steam/config/html/", "/google/chrome/user data/",
        "/microsoft/edge/user data/", "/mozilla/firefox/profiles/",
        "/opera software/", "/bravesoftware/brave-browser/user data/",
        "/discord/", "/slack/", "/teams/",
    )
    is_browser_profile = any(marker in normal_path for marker in browser_profile_markers)
    # LevelDB/RocksDB control and table files are database state, not
    # disposable cache. Protect them regardless of vendor-specific directory names.
    database_sidecar = (
        name in {"lock", "current", "log", "log.old"} or
        name.startswith(("manifest-", "options-")) or
        name.endswith(("-journal", "-wal", "-shm", ".ldb", ".sst")) or
        name.endswith((".sqlite", ".sqlite3", ".db-wal", ".db-shm", ".db-journal"))
    )
    browser_sensitive_names = {
        "cookies", "login data", "login data for account", "web data",
        "secure preferences", "visited links", "trust tokens",
        "reporting and nel", "affiliation database",
    }
    if name in browser_sensitive_names:
        return {"risk": "Protected", "reason": "Sensitive browser or embedded-application profile data (cookies, credentials, preferences, browsing history, trust tokens, or reporting state). PC Guardian never offers profile data for routine cleanup.", "selectable": False}
    if database_sidecar:
        return {"risk": "Protected", "reason": "Browser/application database, journal, write-ahead log, shared-memory sidecar, or active database control file. These files may contain profile data or be required for database consistency; PC Guardian never offers them for routine cleanup.", "selectable": False}

    # Shader caches are a separate maintenance category. Keep them out of the
    # ordinary junk-cleanup selection path; Windows/GPU drivers can rebuild them.
    shader_cache_markers = (
        "/d3dscache/", "/directx shader cache/", "/amd/dxcache/",
        "/amd/glcache/", "/amd/vkcache/", "/amd/shadercache/",
        "/nvidia/dxcache/", "/nvidia/glcache/",
    )
    shader_extension = suffix in {".dxcache", ".shadercache", ".vksc"}
    if shader_extension or any(marker in normal_path for marker in shader_cache_markers):
        return {"risk": "Protected", "reason": "GPU shader cache (DirectX/AMD/NVIDIA). This is separate from ordinary temporary files. Windows or the graphics driver can rebuild it; clearing it can cause shader recompilation and temporary stutter. PC Guardian excludes shader caches from routine cleanup.", "selectable": False}

'''
    if block.strip() in text:
        return text
    return text.replace(marker, block + marker, 1)

edit("core/intelligence.py", patch_intelligence, "Classifier protection")

# Enforce the same policy immediately before deletion, regardless of UI labels.
def patch_cleaner(text):
    marker = '    name = path.name.casefold()'
    if marker not in text:
        raise SystemExit("Could not find deletion-time cleanup type gate")
    block = r'''    normal = str(path).replace("\\", "/").casefold()
    while "//" in normal:
        normal = normal.replace("//", "/")
    name = path.name.casefold()
    # Fail closed for LevelDB/RocksDB control and table files everywhere.
    browser_db_name = (
        name in {"lock", "current", "log", "log.old"} or
        name.startswith(("manifest-", "options-")) or
        name.endswith((".ldb", ".sst", "-journal", "-wal", "-shm",
                       ".sqlite", ".sqlite3", ".db-wal", ".db-shm", ".db-journal"))
    )
    browser_profile_markers = (
        "/steam/htmlcache/", "/steam/config/html/", "/google/chrome/user data/",
        "/microsoft/edge/user data/", "/mozilla/firefox/profiles/",
        "/opera software/", "/bravesoftware/brave-browser/user data/",
        "/discord/", "/slack/", "/teams/",
    )
    browser_sensitive_names = {
        "cookies", "login data", "login data for account", "web data",
        "secure preferences", "visited links", "trust tokens",
        "reporting and nel", "affiliation database",
    }
    if name in browser_sensitive_names:
        return True
    if browser_db_name:
        return True
    shader_markers = (
        "/d3dscache/", "/directx shader cache/", "/amd/dxcache/",
        "/amd/glcache/", "/amd/vkcache/", "/amd/shadercache/",
        "/nvidia/dxcache/", "/nvidia/glcache/",
    )
    if any(marker in normal for marker in shader_markers) or ntpath.splitext(str(path))[1].casefold() in {".dxcache", ".shadercache", ".vksc"}:
        return True
'''
    # Replace existing name assignment with the extended gate; preserve later logic.
    return text.replace(marker, block.rstrip(), 1)

edit("core/cleaner.py", patch_cleaner, "Deletion-time safety gate")

# Add readable reasons for recognized browser caches without changing safe selection rules.
def patch_browser_reason(text):
    needle = '    is_browser_profile = any(marker in normal_path for marker in browser_profile_markers)'
    # The database protection above already gives precise reasons for dangerous files.
    # Browser cache entries that pass the database gate get a distinct explanation.
    insertion = r'''    is_recognised_browser_cache = any(marker in normal_path for marker in (
        "/google/chrome/user data/", "/microsoft/edge/user data/",
        "/mozilla/firefox/profiles/", "/steam/htmlcache/",
        "/bravesoftware/brave-browser/user data/", "/opera software/",
    ))
'''
    if needle not in text:
        raise SystemExit("Browser classification marker missing")
    if insertion.strip() not in text:
        text = text.replace(needle, needle + "\n" + insertion.rstrip(), 1)
    # Give ordinary cache files a meaningful reason while keeping all database
    # sidecars and active control files protected by the earlier hard gate.
    result_line = '    return {"risk": risk, "reason": reason, "selectable": selectable}'
    reason_block = '''    if is_recognised_browser_cache and risk == "Review":
        reason = ("Recognised browser or embedded-app cache file. This location alone "
                  "does not prove a file is disposable: profile databases, journals, "
                  "WAL/SHM sidecars and lock/control files are protected separately. "
                  "Ordinary cache content may be rebuilt by the application; verify the "
                  "full path and close the application before cleanup.")
'''
    if "Recognised browser or embedded-app cache file." not in text:
        if result_line not in text:
            raise SystemExit("Could not locate cleanup classifier result to improve browser-cache reason")
        text = text.replace(result_line, reason_block + result_line, 1)
    return text

edit("core/intelligence.py", patch_browser_reason, "Browser cache context")

# Add a hard completeness check to CSV export. If the scanner reports more
# candidates than the retained/exportable list, do not silently create a partial audit.
def patch_export(text):
    needle = '''        rows = getattr(self, "cleanup_all_rows", [])
        if not rows:
'''
    replacement = '''        rows = getattr(self, "cleanup_all_rows", [])
        meta = getattr(self, "cleanup_meta", {}) or {}
        expected = None
        for key in ("reviewable_candidates", "total_candidates", "candidate_count", "found_candidates", "cleanup_candidates", "entries_found", "total_entries", "candidates_found", "candidate_total"):
            value = meta.get(key) if isinstance(meta, dict) else None
            if isinstance(value, int) and value >= 0:
                expected = value
                break
        if expected is not None and len(rows) < expected:
            QMessageBox.warning(
                self,
                "Incomplete candidate audit",
                f"PC Guardian found {expected:,} cleanup candidates but only retained {len(rows):,} for export. "
                f"The CSV would omit {expected - len(rows):,} entries. Export cancelled so the audit cannot be mistaken for complete. "
                "Use the full candidate export from the scan results, or increase the retained-candidate limit and scan again."
            )
            return
        if not rows:
'''
    if needle not in text:
        raise SystemExit("CSV export completeness insertion point missing")
    if "Incomplete candidate audit" in text:
        return text
    return text.replace(needle, replacement, 1)

edit("ui/main_window.py", patch_export, "CSV completeness warning")

# Regression tests for classification and deletion-time enforcement.
tests = root / "tests/test_cleaner_safety.py"
t = tests.read_text(encoding="utf-8")
if "class BrowserDatabaseAndShaderCacheProtectionTests" not in t:
    t += r'''

class BrowserDatabaseAndShaderCacheProtectionTests(unittest.TestCase):
    def test_browser_database_sidecars_are_protected(self):
        from core.intelligence import classify_cleanup_file
        cases = [
            r"C:\Users\Test\AppData\Local\Google\Chrome\User Data\Default\Login Data-journal",
            r"C:\Users\Test\AppData\Local\Microsoft\Edge\User Data\Default\Web Data-wal",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Favicons-journal",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\000123.ldb",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\LOCK",
            r"C:\Users\Test\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\LOG",
            r"C:\Users\Test\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\LOG.old",
            r"C:\Users\Test\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\Local Storage\leveldb\MANIFEST-000001",
            r"C:\Users\Test\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\Local Storage\leveldb\OPTIONS-000005",
            r"C:\Users\Test\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\Local Storage\leveldb\000123.ldb",
            r"C:\Users\Test\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\Local Storage\leveldb\000124.sst",
        ]
        for path in cases:
            with self.subTest(path=path):
                result = classify_cleanup_file(path, 4096, 720)
                self.assertFalse(result["selectable"])
                self.assertEqual(result["risk"], "Protected")
                self.assertIn("database", result["reason"].casefold())

    def test_browser_database_sidecars_are_blocked_at_deletion(self):
        from core.cleaner import _cleanup_type_is_blocked
        cases = [
            r"C:\Users\Test\AppData\Local\Google\Chrome\User Data\Default\Login Data-journal",
            r"C:\Users\Test\AppData\Local\Microsoft\Edge\User Data\Default\Web Data-wal",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Favicons-journal",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\000123.ldb",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\LOCK",
            r"C:\Users\Test\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\LOG",
            r"C:\Users\Test\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\LOG.old",
            r"C:\Users\Test\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\Local Storage\leveldb\MANIFEST-000001",
            r"C:\Users\Test\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\Local Storage\leveldb\OPTIONS-000005",
            r"C:\Users\Test\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\Local Storage\leveldb\000123.ldb",
            r"C:\Users\Test\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\Local Storage\leveldb\000124.sst",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertTrue(_cleanup_type_is_blocked(Path(path)))

    def test_directx_and_amd_shader_cache_are_separate_and_protected(self):
        from core.intelligence import classify_cleanup_file
        cases = [
            r"C:\Users\Test\AppData\Local\D3DSCache\shader.dxcache",
            r"C:\Users\Test\AppData\Local\AMD\DxCache\shader.bin",
            r"C:\Users\Test\AppData\Local\AMD\GLCache\shader.bin",
        ]
        for path in cases:
            with self.subTest(path=path):
                result = classify_cleanup_file(path, 4096, 720)
                self.assertFalse(result["selectable"])
                self.assertEqual(result["risk"], "Protected")
                self.assertIn("shader cache", result["reason"].casefold())

    def test_shader_cache_is_blocked_at_deletion(self):
        from core.cleaner import _cleanup_type_is_blocked
        cases = [
            r"C:\Users\Test\AppData\Local\D3DSCache\shader.dxcache",
            r"C:\Users\Test\AppData\Local\AMD\DxCache\shader.bin",
            r"C:\Users\Test\AppData\Local\AMD\GLCache\shader.bin",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertTrue(_cleanup_type_is_blocked(Path(path)))
'''
    tests.write_text(t, encoding="utf-8")

print("Applied browser database protection, shader-cache separation, and incomplete-export guard.")


# Regression coverage for profile files whose names do not reveal a file extension.
tests = root / "tests/test_cleaner_safety.py"
t = tests.read_text(encoding="utf-8")
if "class BrowserSensitiveProfileDataTests" not in t:
    t += r'''

class BrowserSensitiveProfileDataTests(unittest.TestCase):
    def test_sensitive_browser_profile_files_are_protected(self):
        from core.intelligence import classify_cleanup_file
        cases = [
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Cookies",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Login Data",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Login Data For Account",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Web Data",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Secure Preferences",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Visited Links",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Trust Tokens",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Reporting and NEL",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Affiliation Database",
        ]
        for path in cases:
            with self.subTest(path=path):
                result = classify_cleanup_file(path, 4096, 720)
                self.assertFalse(result["selectable"])
                self.assertEqual(result["risk"], "Protected")

    def test_sensitive_browser_profile_files_are_blocked_at_deletion(self):
        from core.cleaner import _cleanup_type_is_blocked
        cases = [
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Cookies",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Login Data",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Login Data For Account",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Web Data",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Secure Preferences",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Visited Links",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Trust Tokens",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Reporting and NEL",
            r"C:\Users\Test\AppData\Roaming\Steam\htmlcache\Affiliation Database",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertTrue(_cleanup_type_is_blocked(Path(path)))
'''
    tests.write_text(t, encoding="utf-8")
