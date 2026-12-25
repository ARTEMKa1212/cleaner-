from pathlib import Path
import os

os.chdir(os.environ.get("PCG_SOURCE", "."))

app = Path("core/app_cleanup.py")
s = app.read_text(encoding="utf-8")
if "def get_running_process_names" not in s:
    s += r'''

# Application-specific cleaners are disabled while their owning application is
# running. This is a second safety condition, independent of file locks.
_CUSTOM_PROCESS_NAMES_BY_LABEL = {}
_PROCESS_NAMES_BY_LABEL = {
    "steam web cache": {"steam", "steamwebhelper"},
    "steam http cache": {"steam", "steamwebhelper"},
    "epic games launcher web cache": {"epicgameslauncher", "epicwebhelper"},
    "discord cache": {"discord"},
    "slack cache": {"slack"},
    "microsoft teams cache": {"msteams", "teams", "msteamsupdate"},
    "spotify browser cache": {"spotify"},
    "zoom cache": {"zoom", "zoomworkplace"},
    "chrome cache": {"chrome"},
    "edge cache": {"msedge"},
    "brave cache": {"brave"},
    "vivaldi cache": {"vivaldi"},
    "opera cache": {"opera"},
    "firefox cache": {"firefox"},
}


def get_running_process_names():
    """Return normalised process executable names; None means inspection failed."""
    try:
        import psutil
        names = set()
        for process in psutil.process_iter(["name"]):
            try:
                value = process.info.get("name") or ""
                if value:
                    names.add(_normalise_name(Path(value).stem))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return names
    except Exception:
        # Fail closed: if process state cannot be inspected, app caches are not
        # offered for cleanup. Windows/system temp cleaners remain available.
        return None


def is_application_running(category, running_process_names=None):
    """Check whether the application owning an app-cache category is running."""
    label = str(category or "").strip().casefold()
    if not label.endswith("cache"):
        return False
    if running_process_names is None:
        return True
    expected = set(_PROCESS_NAMES_BY_LABEL.get(label, set()))
    expected.update(_CUSTOM_PROCESS_NAMES_BY_LABEL.get(label, set()))
    if not expected:
        app_name = label[:-5].strip()
        expected = {_normalise_name(app_name)} if app_name else set()
    return bool(expected.intersection(running_process_names))


def application_display_name(category):
    """Return a concise application name for the scan summary."""
    label = str(category or "").strip()
    known = {
        "steam web cache": "Steam", "steam http cache": "Steam",
        "epic games launcher web cache": "Epic Games Launcher",
        "discord cache": "Discord", "slack cache": "Slack",
        "microsoft teams cache": "Microsoft Teams", "spotify browser cache": "Spotify",
        "zoom cache": "Zoom", "chrome cache": "Chrome", "edge cache": "Edge",
        "brave cache": "Brave", "vivaldi cache": "Vivaldi", "opera cache": "Opera",
        "firefox cache": "Firefox",
    }
    if label.casefold() in known:
        return known[label.casefold()]
    if label.casefold().endswith(" cache"):
        return label[:-6].strip()
    if label.casefold().endswith("cache"):
        return label[:-5].strip()
    return label
'''

# Allow custom definitions to provide exact process names for apps whose
# executable name differs from their display name.
s = s.replace('''                root = _safe_cache_root(candidate, base)
                if root is not None:
                    yield root, label.strip()[:80]
''', '''                root = _safe_cache_root(candidate, base)
                if root is not None:
                    clean_label = label.strip()[:80]
                    process_names = rule.get("process_names", [])
                    if isinstance(process_names, list) and process_names and all(isinstance(x, str) and x.strip() for x in process_names):
                        _CUSTOM_PROCESS_NAMES_BY_LABEL[clean_label.casefold()] = {_normalise_name(Path(x.strip()).stem) for x in process_names}
                    yield root, clean_label
''')
# Reset custom process mappings each discovery so removed/invalid definitions do not linger.
s = s.replace('''    env = os.environ if env is None else env
    names = _installed_names(software)
''', '''    env = os.environ if env is None else env
    _CUSTOM_PROCESS_NAMES_BY_LABEL.clear()
    names = _installed_names(software)
''')
# Prefer explicit custom definitions over generic discovery for duplicate roots.
s = s.replace("""    sources = (_builtin_roots(names, bases), _browser_profile_roots(names, bases),
               _generic_roots(names, bases), _custom_definitions(bases, names))
""", """    sources = (_builtin_roots(names, bases), _browser_profile_roots(names, bases),
               _custom_definitions(bases, names), _generic_roots(names, bases))
""")
app.write_text(s, encoding="utf-8")

cleaner = Path("core/cleaner.py")
s = cleaner.read_text(encoding="utf-8")
# Snapshot processes once per scan, and omit application caches whose app is open.
needle = '''    error_samples = []

    def account_candidate(path, size, modified, category):
'''
replacement = '''    error_samples = []
    from core.app_cleanup import get_running_process_names, is_application_running, application_display_name
    candidate_roots = _candidate_roots()
    has_app_roots = any(str(category).casefold().endswith("cache") for _, category in candidate_roots)
    running_processes = get_running_process_names() if has_app_roots else set()
    active_apps_skipped = set()

    def account_candidate(path, size, modified, category):
'''
if needle not in s:
    raise SystemExit("Scan process snapshot insertion point missing")
s = s.replace(needle, replacement, 1)
s = s.replace('''    for root, category in _candidate_roots():
        if cancel is not None and cancel():
''', '''    for root, category in candidate_roots:
        if is_application_running(category, running_processes):
            app_name = application_display_name(category)
            active_apps_skipped.add(app_name)
            skip_reason = ("process state could not be verified" if running_processes is None
                           else f"{app_name} is running")
            root_stats.append({"root": str(root), "files_checked": 0, "candidates": 0,
                               "errors": 0, "status": f"skipped because {skip_reason}"})
            continue
        if cancel is not None and cancel():
''', 1)
s = s.replace('''        "protected_bytes": protected_bytes,
        "directories_checked": directories_checked,
''', '''        "protected_bytes": protected_bytes,
        "active_apps_skipped": sorted(active_apps_skipped),
        "process_inspection_failed": has_app_roots and running_processes is None,
        "directories_checked": directories_checked,
''', 1)
# Recheck owning application state immediately before any selected file is moved.
needle = '''    required_identity = {"device", "inode", "size", "mtime_ns", "ctime_ns"}
    for entry in paths:
'''
replacement = '''    from core.app_cleanup import get_running_process_names, is_application_running
    has_app_roots = any(str(category).casefold().endswith("cache") for _, category, _ in roots)
    running_processes = get_running_process_names() if has_app_roots else set()
    required_identity = {"device", "inode", "size", "mtime_ns", "ctime_ns"}
    for entry in paths:
'''
if needle not in s:
    raise SystemExit("Delete process snapshot insertion point missing")
s = s.replace(needle, replacement, 1)
needle = '''            candidate, root, category = matched
            if _contains_reparse_component(candidate, root):
'''
replacement = '''            candidate, root, category = matched
            if is_application_running(category, running_processes):
                reason = f"Related application is running ({category}); close it and run a fresh scan"
                continue
            if _contains_reparse_component(candidate, root):
'''
if needle not in s:
    raise SystemExit("Delete process recheck insertion point missing")
s = s.replace(needle, replacement, 1)
cleaner.write_text(s, encoding="utf-8")

ui = Path("ui/main_window.py")
s = ui.read_text(encoding="utf-8")
needle = '''        summary += f" · {self.cleanup_meta.get('protected_candidates', 0):,} protected entries cannot be selected"
        summary += " · files older than 24 hours · hover assessment for explanation"
'''
replacement = '''        active_apps = self.cleanup_meta.get("active_apps_skipped", [])
        if active_apps:
            if self.cleanup_meta.get("process_inspection_failed"):
                summary += " · app caches skipped because process status could not be verified"
            else:
                summary += " · app caches skipped while running: " + ", ".join(active_apps)
        summary += f" · {self.cleanup_meta.get('protected_candidates', 0):,} protected entries cannot be selected"
        summary += " · files older than 24 hours · hover assessment for explanation"
'''
if needle not in s:
    raise SystemExit("Cleaner summary insertion point missing")
s = s.replace(needle, replacement, 1)
ui.write_text(s, encoding="utf-8")

# Update custom cleaner documentation to explain optional process guards.
doc = Path("CUSTOM_CLEANERS.md")
s = doc.read_text(encoding="utf-8")
s = s.replace('''    {"scope": "local", "path": "Example Utility/Cache", "label": "Example Utility cache"}
''', '''    {"scope": "local", "path": "Example Utility/Cache", "label": "Example Utility cache", "process_names": ["ExampleUtility.exe"]}
''')
s += "\nOptional `process_names` lists the executable names that must be closed before the cache can be scanned or cleaned. If process inspection fails, application cache roots are skipped. Windows temporary-file cleanup remains available.\n"
doc.write_text(s, encoding="utf-8")

# Tests: deterministic process matching, scan-time skip and deletion-time recheck.
tests = Path("tests/test_app_cleanup.py")
s = tests.read_text(encoding="utf-8")
s += '''\n\nclass ApplicationProcessGuardTests(unittest.TestCase):
    def test_known_and_generic_application_process_matching(self):
        from core.app_cleanup import is_application_running
        self.assertTrue(is_application_running("Chrome cache", {"chrome"}))
        self.assertFalse(is_application_running("Chrome cache", {"firefox"}))
        self.assertTrue(is_application_running("Example Utility cache", {"exampleutility"}))
        self.assertFalse(is_application_running("Temporary files", {"chrome"}))

    def test_process_inspection_failure_fails_closed_for_app_caches(self):
        from core.app_cleanup import is_application_running
        self.assertTrue(is_application_running("Discord cache", None))
        self.assertFalse(is_application_running("Temporary files", None))
'''
tests.write_text(s, encoding="utf-8")

custom_tests = Path("tests/test_app_cleanup.py")
ct = custom_tests.read_text(encoding="utf-8")
ct += """

class CustomCleanerProcessNamesTests(unittest.TestCase):
    def test_custom_rule_can_define_owning_process_names(self):
        import json
        from core.app_cleanup import discover_application_cache_roots, is_application_running
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / "Local"
            roaming = Path(tmp) / "Roaming"
            cache = local / "Example Utility" / "Cache"
            cache.mkdir(parents=True)
            folder = roaming / "PC Guardian" / "cleaners"
            folder.mkdir(parents=True)
            definition = {
                "schema_version": 1,
                "application_names": ["Example Utility"],
                "roots": [{"scope": "local", "path": "Example Utility/Cache",
                           "label": "Utility cache", "process_names": ["utility-helper.exe"]}]
            }
            (folder / "utility.json").write_text(json.dumps(definition), encoding="utf-8")
            rows = discover_application_cache_roots([{"name": "Example Utility"}],
                {"LOCALAPPDATA": str(local), "APPDATA": str(roaming)})
            self.assertIn((cache.resolve(), "Utility cache"), rows)
            self.assertTrue(is_application_running("Utility cache", {"utilityhelper"}))
"""
custom_tests.write_text(ct, encoding="utf-8")

deep = Path("tests/test_cleaner_deep.py")
s = deep.read_text(encoding="utf-8")
s += '''\n\nclass ApplicationProcessScanTests(unittest.TestCase):
    def test_scan_skips_cache_root_when_application_is_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Cache"
            root.mkdir()
            target = root / "cachefile"
            target.write_bytes(b"cache")
            old = time.time() - 48 * 3600
            os.utime(target, (old, old))
            with patch.object(cleaner, "_candidate_roots", return_value=[(root, "Chrome cache")]), \\
                 patch("core.app_cleanup.get_running_process_names", return_value={"chrome"}):
                rows, total, meta = cleaner.find_cleanup_candidates(return_meta=True)
            self.assertEqual(rows, [])
            self.assertEqual(total, 0)
            self.assertEqual(meta["active_apps_skipped"], ["Chrome"])

    def test_delete_rechecks_that_application_is_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Cache"
            root.mkdir()
            target = root / "cachefile"
            target.write_bytes(b"cache")
            old = time.time() - 48 * 3600
            os.utime(target, (old, old))
            entry = _scan_entry(target)
            with patch.object(cleaner, "_candidate_roots", return_value=[(root, "Chrome cache")]), \\
                 patch("core.app_cleanup.get_running_process_names", return_value={"chrome"}), \\
                 patch("core.cleaner._append_cleanup_audit", return_value=True), \\
                 patch("core.cleaner._move_to_recycle_bin") as move:
                result = cleaner.delete_selected([entry], min_age_hours=24)
            self.assertFalse(result[0][1])
            self.assertIn("Related application is running", result[0][2])
            move.assert_not_called()
'''
deep.write_text(s, encoding="utf-8")

# Release metadata.
version = Path("VERSION")
s = version.read_text(encoding="utf-8")
if "0.9.51" not in s:
    raise SystemExit("Expected v0.9.51 VERSION marker")
version.write_text(s.replace("0.9.51", "0.9.52"), encoding="utf-8")
installer = Path("installer.iss")
s = installer.read_text(encoding="utf-8")
if "0.9.51" not in s:
    raise SystemExit("Expected v0.9.51 installer marker")
installer.write_text(s.replace("0.9.51", "0.9.52"), encoding="utf-8")
smoke = Path("scripts/windows_release_smoke.ps1")
s = smoke.read_text(encoding="utf-8")
if "PC_Guardian_Setup_0.9.51.exe" not in s:
    raise SystemExit("Expected v0.9.51 smoke-test marker")
smoke.write_text(s.replace("PC_Guardian_Setup_0.9.51.exe", "PC_Guardian_Setup_0.9.52.exe"), encoding="utf-8")
progress = Path("DEVELOPMENT_PROGRESS.md")
progress.write_text(progress.read_text(encoding="utf-8") + """

## v0.9.52 — Application process guards
- Skip application cache roots while their owning application is running.
- Snapshot process names once per scan; recheck process state immediately before cleanup.
- Fail closed for application cache roots when process inspection is unavailable.
- Support optional process executable names in user-defined cleaner rules.
- Report which application caches were skipped because the application is open.
""", encoding="utf-8")
Path("RELEASE_NOTES_v0.9.52.md").write_text("""# PC Guardian v0.9.52 — Application process guards

- Application cache folders are not scanned for cleanup while their owning app is running.
- The process state is checked again immediately before a selected file is moved to the Recycle Bin.
- If process inspection fails, application cache cleanup fails closed; Windows temporary-file cleanup remains available.
- Custom cleaner JSON rules can specify `process_names` for applications whose executable names differ from their display names.
- The cleanup summary identifies application caches skipped because the application is open.
""", encoding="utf-8")
print("Applied v0.9.52 application process guards.")