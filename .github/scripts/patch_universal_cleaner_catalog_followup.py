from pathlib import Path
import os

os.chdir(os.environ.get("PCG_SOURCE", "."))
app = Path('core/app_cleanup.py')
s = app.read_text(encoding='utf-8')
# The broad Steam/Epic webcache roots contain profile databases and session state.
# Keep only the explicit disposable Chromium cache children.
s = s.replace('''    ({"steam"}, [("local", "Steam/htmlcache", "Steam web cache"),
                 ("local", "Steam/appcache/httpcache", "Steam HTTP cache")]),
''', '''    ({"steam"}, [("local", "Steam/htmlcache/Cache", "Steam web cache"),
                 ("local", "Steam/htmlcache/Code Cache", "Steam web cache"),
                 ("local", "Steam/htmlcache/GPUCache", "Steam web cache"),
                 ("local", "Steam/appcache/httpcache", "Steam HTTP cache")]),
''')
s = s.replace('''        ("local", "EpicGamesLauncher/Saved/webcache", "Epic Games Launcher web cache"),
        ("local", "EpicGamesLauncher/Saved/webcache_4430", "Epic Games Launcher web cache")]),
''', '''        ("local", "EpicGamesLauncher/Saved/webcache/Cache", "Epic Games Launcher web cache"),
        ("local", "EpicGamesLauncher/Saved/webcache/Code Cache", "Epic Games Launcher web cache"),
        ("local", "EpicGamesLauncher/Saved/webcache/GPUCache", "Epic Games Launcher web cache"),
        ("local", "EpicGamesLauncher/Saved/webcache_4430/Cache", "Epic Games Launcher web cache"),
        ("local", "EpicGamesLauncher/Saved/webcache_4430/Code Cache", "Epic Games Launcher web cache"),
        ("local", "EpicGamesLauncher/Saved/webcache_4430/GPUCache", "Epic Games Launcher web cache")]),
''')
s = s.replace('''    ({"zoom", "zoom workplace"}, [("roaming", "Zoom/data", "Zoom cache")]),
''', '''    ({"zoom", "zoom workplace"}, [("roaming", "Zoom/data/Cache", "Zoom cache"),
                                   ("roaming", "Zoom/data/Code Cache", "Zoom cache"),
                                   ("roaming", "Zoom/data/GPUCache", "Zoom cache")]),
''')
# Teams has a conventional Electron cache layout.
anchor = '    ({"spotify"}, [("local", "Spotify/Browser/Cache", "Spotify browser cache"),'
teams = '''    ({"microsoft teams", "teams"}, [("local", "Microsoft/Teams/Cache", "Microsoft Teams cache"),
                                    ("local", "Microsoft/Teams/Code Cache", "Microsoft Teams cache"),
                                    ("local", "Microsoft/Teams/GPUCache", "Microsoft Teams cache"),
                                    ("local", "Packages/MSTeams_8wekyb3d8bbwe/LocalCache/Microsoft/MSTeams/Cache", "Microsoft Teams cache")]),
'''
if '"microsoft teams"' not in s:
    if anchor not in s:
        raise SystemExit('Spotify rule insertion point missing')
    s = s.replace(anchor, teams + anchor, 1)
# A cache root must be inside the trusted AppData root and have no reparse component.
s = s.replace('''        if is_reparse_or_symlink(base) or has_reparse_component(candidate, stop_at=base):
''', '''        if (is_reparse_or_symlink(base) or is_reparse_or_symlink(candidate) or
                has_reparse_component(candidate, stop_at=base)):
''')
# Do not treat broad browser parent directories as cache roots for generic or custom rules.
s = s.replace('''    "webcache", "webcache_4430", "htmlcache", "cache2", "cacheddata",
''', '''    "cache2", "cacheddata",
''')
# Centralise browser profile cleaners in the same catalogue.
if "_BROWSER_PROFILE_RULES = [" not in s:
    marker = "\n\ndef _normalise_name(value: str) -> str:\n"
    rules = """
_BROWSER_PROFILE_RULES = [
    ({"google chrome", "chrome"}, "Google/Chrome/User Data", "chromium", "Chrome cache"),
    ({"microsoft edge", "edge"}, "Microsoft/Edge/User Data", "chromium", "Edge cache"),
    ({"brave", "brave browser"}, "BraveSoftware/Brave-Browser/User Data", "chromium", "Brave cache"),
    ({"vivaldi"}, "Vivaldi/User Data", "chromium", "Vivaldi cache"),
    ({"opera", "opera stable"}, "Opera Software/Opera Stable", "direct", "Opera cache"),
    ({"mozilla firefox", "firefox"}, "Mozilla/Firefox/Profiles", "firefox", "Firefox cache"),
]
"""
    s = s.replace(marker, "\n" + rules + marker, 1)
    browser_function = """
def _browser_profile_roots(names, bases):
    installed = {_normalise_name(x) for x in names}
    cache_names = ("Cache", "Code Cache", "GPUCache", "DawnCache")
    for aliases, relative, mode, label in _BROWSER_PROFILE_RULES:
        if not installed.intersection({_normalise_name(x) for x in aliases}):
            continue
        base = bases.get("local")
        if base is None:
            continue
        profile_root = base / Path(relative)
        try:
            if has_reparse_component(profile_root, stop_at=base) or not profile_root.is_dir():
                continue
            profiles = list(profile_root.iterdir()) if mode in {"chromium", "firefox"} else [profile_root]
        except OSError:
            continue
        for profile in profiles:
            if mode == "chromium" and not (profile.name.casefold() == "default" or profile.name.casefold().startswith("profile ")):
                continue
            if mode == "firefox" and not profile.is_dir():
                continue
            targets = ("cache2",) if mode == "firefox" else cache_names
            for cache_name in targets:
                root = _safe_cache_root(profile / cache_name, base)
                if root is not None:
                    yield root, label
"""
    marker = "\ndef discover_application_cache_roots(software=None, env=None):\n"
    if marker not in s:
        raise SystemExit("Browser catalogue insertion point missing")
    s = s.replace(marker, browser_function + marker, 1)
s = s.replace("sources = (_builtin_roots(names, bases), _generic_roots(names, bases),\n               _custom_definitions(bases, names))",
              "sources = (_builtin_roots(names, bases), _browser_profile_roots(names, bases),\n               _generic_roots(names, bases), _custom_definitions(bases, names))")
# Remove the duplicated browser/Electron/Firefox path lists from the scanner.
cleaner = Path("core/cleaner.py")
cs = cleaner.read_text(encoding="utf-8")
start = cs.find("        # Chromium cache folders only.")
end = cs.find("        # GPU driver shader caches", start) if start >= 0 else -1
if start >= 0 and end > start:
    cs = cs[:start] + cs[end:]
start = cs.find("        # Firefox's disk cache")
end = cs.find("        # Thumbnail databases", start) if start >= 0 else -1
if start >= 0 and end > start:
    cs = cs[:start] + cs[end:]
cleaner.write_text(cs, encoding="utf-8")

# The deep scanner test now supplies an installed-software inventory, because
# application cleaners are intentionally disabled when inventory is unavailable.
deep = Path("tests/test_cleaner_deep.py")
dt = deep.read_text(encoding="utf-8")
dt = dt.replace(
    "with patch.dict(os.environ, {'LOCALAPPDATA':str(local), 'APPDATA':str(base/'Roaming'), 'WINDIR':str(base/'Windows')}, clear=False):",
    "with patch.dict(os.environ, {'LOCALAPPDATA':str(local), 'APPDATA':str(base/'Roaming'), 'WINDIR':str(base/'Windows')}, clear=False), \
                 patch('core.software.list_installed_software', return_value=[{'name':'Discord'}]):")
deep.write_text(dt, encoding="utf-8")

# Deletion independently rejects unknown files even with a valid scan identity.
safety_tests = Path("tests/test_cleaner_safety.py")
st = safety_tests.read_text(encoding="utf-8")
if "test_unknown_file_type_is_rejected_at_deletion_time" not in st:
    st += """

class UnknownFileDeletionGateTests(unittest.TestCase):
    def test_unknown_file_type_is_rejected_at_deletion_time(self):
        from core.cleaner import _file_identity, delete_selected
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Cache"
            root.mkdir()
            target = root / "mystery.payload"
            target.write_bytes(b"not a known cache payload")
            old = time.time() - 48 * 3600
            os.utime(target, (old, old))
            entry = {"path": str(target), "identity": _file_identity(target.stat(follow_symlinks=False))}
            with patch("core.cleaner._candidate_roots", return_value=[(root, "Example cache")]), \
                 patch("core.cleaner._append_cleanup_audit", return_value=True), \
                 patch("core.cleaner._move_to_recycle_bin") as move:
                result = delete_selected([entry], min_age_hours=24)
            self.assertFalse(result[0][1])
            self.assertIn("not recognised", result[0][2])
            move.assert_not_called()
"""
safety_tests.write_text(st, encoding="utf-8")

deep_test = Path("tests/test_cleaner_deep.py")
dt = deep_test.read_text(encoding="utf-8")
dt = dt.replace("self.assertIn(str(local/'Discord'/'Cache'), paths)",
                "self.assertIn(str((local/'Discord'/'Cache').resolve()), paths)")
deep_test.write_text(dt, encoding="utf-8")

app.write_text(s, encoding='utf-8')

# Update existing app-root tests to enforce narrow rules.
tests = Path('tests/test_app_cleanup.py')
t = tests.read_text(encoding='utf-8')
t = t.replace('''            local=Path(tmp)/"Local"; cache=local/"Steam"/"htmlcache"
            cache.mkdir(parents=True)
            env={"LOCALAPPDATA":str(local)}
            self.assertEqual(discover_application_cache_roots([],env),[])
            rows=discover_application_cache_roots([{"name":"Steam"}],env)
            self.assertEqual([x[0] for x in rows],[cache.resolve()])
            self.assertEqual(rows[0][1],"Steam web cache")
''', '''            local=Path(tmp)/"Local"; cache=local/"Steam"/"htmlcache"/"Cache"
            cache.mkdir(parents=True)
            env={"LOCALAPPDATA":str(local)}
            self.assertEqual(discover_application_cache_roots([],env),[])
            rows=discover_application_cache_roots([{"name":"Steam"}],env)
            self.assertIn((cache.resolve(), "Steam web cache"), rows)
            self.assertFalse(any(path == cache.parent.resolve() for path,_ in rows))
''')
t = t.replace('''            cache=local/"EpicGamesLauncher"/"Saved"/"webcache"
            cache.mkdir(parents=True)
            (local/"Epic Games"/"Games").mkdir(parents=True)
            rows=discover_application_cache_roots([{"name":"Epic Games Launcher"}],{"LOCALAPPDATA":str(local)})
            paths=[x[0] for x in rows]
            self.assertIn(cache.resolve(),paths)
            self.assertFalse(any(Path(x).name == "Games" for x in paths))
''', '''            cache=local/"EpicGamesLauncher"/"Saved"/"webcache"/"Cache"
            cache.mkdir(parents=True)
            (local/"Epic Games"/"Games").mkdir(parents=True)
            rows=discover_application_cache_roots([{"name":"Epic Games Launcher"}],{"LOCALAPPDATA":str(local)})
            paths=[x[0] for x in rows]
            self.assertIn(cache.resolve(),paths)
            self.assertNotIn((local/"EpicGamesLauncher"/"Saved"/"webcache").resolve(),paths)
            self.assertFalse(any(Path(x).name == "Games" for x in paths))
''')
tests.write_text(t, encoding='utf-8')

# Add browser profile discovery regression tests.
if 'test_chromium_profiles_only_expose_cache_subfolders' not in t:
    marker = '    def test_generic_registered_application_cache_is_discovered(self):\n'
    addition = '''    def test_chromium_profiles_only_expose_cache_subfolders(self):
        with tempfile.TemporaryDirectory() as tmp:
            local=Path(tmp)/"Local"
            cache=local/"Google"/"Chrome"/"User Data"/"Default"/"Cache"
            cache.mkdir(parents=True)
            (local/"Google"/"Chrome"/"User Data"/"Default"/"Local Storage").mkdir()
            rows=discover_application_cache_roots([{"name":"Google Chrome"}],{"LOCALAPPDATA":str(local)})
            self.assertIn((cache.resolve(), "Chrome cache"), rows)
            self.assertFalse(any("Local Storage" in str(path) for path,_ in rows))

    def test_firefox_only_exposes_cache2_not_profile_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            local=Path(tmp)/"Local"
            profile=local/"Mozilla"/"Firefox"/"Profiles"/"abc.default-release"
            cache=profile/"cache2"; cache.mkdir(parents=True)
            (profile/"storage").mkdir()
            rows=discover_application_cache_roots([{"name":"Mozilla Firefox"}],{"LOCALAPPDATA":str(local)})
            self.assertIn((cache.resolve(), "Firefox cache"), rows)
            self.assertFalse(any(path == profile.resolve() for path,_ in rows))

'''
    if marker not in t:
        raise SystemExit('Generic app test insertion point missing')
    t = t.replace(marker, addition + marker, 1)

# Version, installer and smoke-test metadata.
version = Path('VERSION')
v = version.read_text(encoding='utf-8')
if '0.9.50' not in v:
    raise SystemExit('Expected 0.9.50 VERSION marker')
version.write_text(v.replace('0.9.50', '0.9.51'), encoding='utf-8')
installer = Path('installer.iss')
s = installer.read_text(encoding='utf-8')
if '0.9.50' not in s:
    raise SystemExit('Expected 0.9.50 installer marker')
installer.write_text(s.replace('0.9.50', '0.9.51'), encoding='utf-8')
smoke = Path('scripts/windows_release_smoke.ps1')
s = smoke.read_text(encoding='utf-8')
if 'PC_Guardian_Setup_0.9.50.exe' not in s:
    raise SystemExit('Expected 0.9.50 smoke-test marker')
smoke.write_text(s.replace('PC_Guardian_Setup_0.9.50.exe', 'PC_Guardian_Setup_0.9.51.exe'), encoding='utf-8')
progress = Path('DEVELOPMENT_PROGRESS.md')
progress.write_text(progress.read_text(encoding='utf-8') + """

## v0.9.51 — Declarative application cleaner catalogue
- Consolidate app-specific cache discovery into a declarative catalogue; add generic registered-app cache discovery and constrained user JSON cleaner definitions.
- Narrow Steam and Epic rules to explicit Cache, Code Cache, GPUCache and HTTP cache subdirectories rather than broad webcache parent folders.
- Make unknown file types non-selectable and repeat classification immediately before Recycle Bin movement.
- Add tests for custom rule path traversal, generic app discovery, browser profile boundaries and fail-closed unknown files.
""", encoding='utf-8')
Path('RELEASE_NOTES_v0.9.51.md').write_text("""# PC Guardian v0.9.51 — Application-aware cleaner catalogue

- Application cache discovery uses built-in definitions, generic registered-app cache discovery and constrained user-defined JSON rules.
- User-defined definitions live in `%APPDATA%\\PC Guardian\\cleaners`. They can target only named cache directories beneath Local/Roaming AppData; unsafe paths and actions are rejected.
- Steam and Epic cleanup roots are narrowed to explicit rebuildable cache subdirectories. Browser profiles, session storage, databases, credentials, saves, settings and application install folders are not cleanup roots.
- Unknown file types and unrecognised locations are excluded by default. The same classification is repeated at deletion time.
- Selected files still require scan-time identity validation and are moved to the Recycle Bin, not permanently deleted.
""", encoding='utf-8')
Path('CUSTOM_CLEANERS.md').write_text("""# User-defined application cleaners

PC Guardian supports optional JSON cleaner definitions in `%APPDATA%\\PC Guardian\\cleaners\\`.

Example:

```json
{
  "schema_version": 1,
  "application_names": ["Example Utility"],
  "roots": [
    {"scope": "local", "path": "Example Utility/Cache", "label": "Example Utility cache"}
  ]
}
```

A rule is enabled only when its application name matches an installed-software entry. `scope` must be `local` or `roaming`; the path must be relative and end in a recognised cache directory. The definition format cannot execute commands, edit the registry, use wildcards, or target arbitrary folders. Paths containing `..`, symlinks, profile/database/settings locations and application install folders are rejected.

Do not add a folder merely because its name contains “cache”. Confirm that it contains rebuildable cache data. When uncertain, do not create a rule.
""", encoding='utf-8')
print('Applied v0.9.51 catalogue refinements and release metadata.')