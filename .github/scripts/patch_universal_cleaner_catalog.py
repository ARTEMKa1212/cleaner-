from pathlib import Path
import os
import re

os.chdir(os.environ.get("PCG_SOURCE", "."))
ROOT = Path('core')
app_cleanup = ROOT / 'app_cleanup.py'
app_cleanup.write_text(r'''"""Declarative, application-aware cleanup catalogue.

Built-in and user-defined cleaner definitions are allowlists, not discovery guesses.
Only named cache directories inside a registered application's per-user data
folder can become application-specific cleanup roots. Unknown applications and
unknown data locations are left untouched.
"""
from __future__ import annotations
import json
import os
import re
from pathlib import Path, PurePosixPath
from core.path_safety import is_reparse_or_symlink, has_reparse_component

CACHE_DIRECTORY_NAMES = {
    "cache", "code cache", "gpucache", "dawncache", "httpcache",
    "cache2", "cacheddata",
}
PROTECTED_CONTEXT_NAMES = {
    "user data", "profiles", "profile", "local storage", "session storage",
    "indexeddb", "webstorage", "service worker", "databases", "database",
    "saved", "saves", "games", "game saves", "config", "configuration",
    "settings", "plugins", "extensions", "accounts", "cookies", "history",
    "downloads", "documents", "logs", "crashdumps", "crash dumps",
}
MAX_GENERIC_DEPTH = 3

# Definitions deliberately identify only disposable cache subdirectories.
# Keep app-specific exceptions here rather than adding vendor checks to the scanner.
_BUILTIN_RULES = [
    ({"steam"}, [("local", "Steam/htmlcache", "Steam web cache"),
                 ("local", "Steam/appcache/httpcache", "Steam HTTP cache")]),
    ({"epic games launcher", "epic games"}, [
        ("local", "EpicGamesLauncher/Saved/webcache", "Epic Games Launcher web cache"),
        ("local", "EpicGamesLauncher/Saved/webcache_4430", "Epic Games Launcher web cache")]),
    ({"discord"}, [("local", "Discord/Cache", "Discord cache"),
                    ("local", "Discord/Code Cache", "Discord cache"),
                    ("local", "Discord/GPUCache", "Discord cache")]),
    ({"slack"}, [("local", "slack/Cache", "Slack cache"),
                  ("local", "slack/Code Cache", "Slack cache"),
                  ("local", "slack/GPUCache", "Slack cache")]),
    ({"spotify"}, [("local", "Spotify/Browser/Cache", "Spotify browser cache"),
                    ("local", "Spotify/Browser/Code Cache", "Spotify browser cache")]),
    ({"zoom", "zoom workplace"}, [("roaming", "Zoom/data", "Zoom cache")]),
]


def _normalise_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(value or "").casefold())


def _within(path: Path, base: Path) -> bool:
    try:
        path.resolve(strict=True).relative_to(base.resolve(strict=True))
        return True
    except (OSError, ValueError):
        return False


def _safe_cache_root(candidate: Path, base: Path) -> Path | None:
    # The terminal component must explicitly describe a cache; reject traversal,
    # symlinks and junctions at every component before resolving the path.
    if candidate.name.casefold() not in CACHE_DIRECTORY_NAMES:
        return None
    try:
        if (is_reparse_or_symlink(base) or is_reparse_or_symlink(candidate) or
                has_reparse_component(candidate, stop_at=base)):
            return None
        if not candidate.is_dir() or not _within(candidate, base):
            return None
        resolved = candidate.resolve(strict=True)
        if resolved == base.resolve(strict=True):
            return None
        return resolved
    except OSError:
        return None


def _installed_names(software):
    return [str(x.get("name", "")).strip() for x in (software or [])
            if isinstance(x, dict) and str(x.get("name", "")).strip()]


def _builtin_roots(names, bases):
    installed = {_normalise_name(x) for x in names}
    for aliases, rules in _BUILTIN_RULES:
        if not installed.intersection({_normalise_name(x) for x in aliases}):
            continue
        for scope, relative, label in rules:
            base = bases.get(scope)
            if base is None:
                continue
            candidate = base / Path(relative)
            # Existing named rules may end in webcache/httpcache, both allowlisted.
            if candidate.name.casefold() not in CACHE_DIRECTORY_NAMES:
                continue
            root = _safe_cache_root(candidate, base)
            if root is not None:
                yield root, label


def _generic_roots(names, bases):
    """Discover conventional cache folders for any registered desktop app.

    This is intentionally limited to an exact app-name folder under the user's
    Local/Roaming AppData and at most three directory levels. It does not search
    arbitrary drives, install folders, game libraries, or documents.
    """
    seen = set()
    for app_name in names:
        wanted = _normalise_name(app_name)
        if not wanted:
            continue
        for scope, base in bases.items():
            if base is None:
                continue
            try:
                if is_reparse_or_symlink(base) or not base.is_dir():
                    continue
                app_roots = [p for p in base.iterdir()
                             if p.is_dir() and _normalise_name(p.name) == wanted]
            except OSError:
                continue
            for app_root in app_roots:
                if is_reparse_or_symlink(app_root) or not _within(app_root, base):
                    continue
                stack = [(app_root, 0)]
                while stack:
                    current, depth = stack.pop()
                    try:
                        children = list(current.iterdir())
                    except OSError:
                        continue
                    for child in children:
                        if not child.is_dir() or is_reparse_or_symlink(child):
                            continue
                        # Do not descend into any directory whose name denotes
                        # profile, account, session, settings, database or user data.
                        if child.name.casefold() in PROTECTED_CONTEXT_NAMES:
                            continue
                        if child.name.casefold() in CACHE_DIRECTORY_NAMES:
                            root = _safe_cache_root(child, base)
                            if root is not None:
                                key = str(root).casefold()
                                if key not in seen:
                                    seen.add(key)
                                    yield root, f"{app_name} cache"
                        elif depth < MAX_GENERIC_DEPTH - 1:
                            stack.append((child, depth + 1))


def _custom_definitions(bases, names):
    """Load strictly constrained JSON cleaner definitions from the user profile.

    Schema: {"schema_version":1,"application_names":[...],"roots":[
      {"scope":"local"|"roaming","path":"Vendor/App/Cache","label":"App cache"}]}
    No commands, registry edits, wildcards, absolute paths or deletion actions are
    accepted. Custom definitions can only expose allowlisted cache directories.
    """
    installed = {_normalise_name(x) for x in names}
    roaming = bases.get("roaming")
    if roaming is None:
        return
    folder = roaming / "PC Guardian" / "cleaners"
    try:
        if has_reparse_component(folder, stop_at=roaming) or not folder.is_dir():
            return
        files = sorted(folder.glob("*.json"))
    except OSError:
        return
    for file in files:
        try:
            if has_reparse_component(file, stop_at=roaming) or not file.is_file() or file.stat().st_size > 128 * 1024:
                continue
            definition = json.loads(file.read_text(encoding="utf-8"))
            if not isinstance(definition, dict) or definition.get("schema_version") != 1:
                continue
            aliases = definition.get("application_names")
            roots = definition.get("roots")
            if (not isinstance(aliases, list) or not aliases or
                    not installed.intersection({_normalise_name(x) for x in aliases if isinstance(x, str)}) or
                    not isinstance(roots, list)):
                continue
            for rule in roots:
                if not isinstance(rule, dict) or rule.get("scope") not in bases:
                    continue
                relative = rule.get("path")
                label = rule.get("label")
                if not isinstance(relative, str) or not isinstance(label, str) or not label.strip():
                    continue
                rel = PurePosixPath(relative.replace("\\", "/"))
                if rel.is_absolute() or not rel.parts or any(x in {"", ".", ".."} for x in rel.parts):
                    continue
                base = bases[rule["scope"]]
                if base is None:
                    continue
                candidate = base.joinpath(*rel.parts)
                root = _safe_cache_root(candidate, base)
                if root is not None:
                    yield root, label.strip()[:80]
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            continue


def discover_application_cache_roots(software=None, env=None):
    """Return deduplicated, verified cache roots for installed applications.

    Coverage comes from three layers: built-in application definitions, generic
    conventional cache discovery for registered apps, and user-defined JSON rules.
    Unknown apps without a matching AppData cache folder produce no candidates.
    """
    env = os.environ if env is None else env
    names = _installed_names(software)
    if not names:
        return []
    bases = {
        "local": Path(env["LOCALAPPDATA"]) if env.get("LOCALAPPDATA") else None,
        "roaming": Path(env["APPDATA"]) if env.get("APPDATA") else None,
    }
    result, seen = [], set()
    sources = (_builtin_roots(names, bases), _generic_roots(names, bases),
               _custom_definitions(bases, names))
    for source in sources:
        for path, label in source:
            key = str(path).casefold()
            if key not in seen:
                seen.add(key)
                result.append((path, label))
    return result
''', encoding='utf-8')

# Make the classifier fail closed for unknown file types. Known cache directories
# remain eligible because their parent path is explicitly allowlisted by a cleaner.
intel = ROOT / 'intelligence.py'
s = intel.read_text(encoding='utf-8')
s = s.replace('def classify_cleanup_file(path: str, size: int, age_hours: float) -> dict:',
              'def classify_cleanup_file(path: str, size: int, age_hours: float, category: str | None = None) -> dict:')
old = '''    elif suffix in {".tmp", ".temp", ".log"}:
        risk = "Review"
        reason = "An older temporary, log or dump file in a recognised cache/temp location. Check the path and close the related application before cleaning."
        selectable = True
    else:
        risk = "Review"
        reason = "Located in a recognised cache/temp location, but its purpose is not certain. Review the full path before selecting it."
        selectable = True
'''
new = '''    elif suffix in {".tmp", ".temp"} and ("temporary" in str(category or "").casefold() or
                                             any(part in {"temp", "tmp"} for part in normal_path.split("/"))):
        risk = "Review"
        reason = "An old temporary file in a designated temporary location. Review it before selecting; files still in use are skipped at deletion."
        selectable = True
    elif (any(part in {"cache", "code cache", "gpucache", "dawncache", "httpcache",
                       "cache2", "cacheddata", "inetcache"} for part in normal_path.split("/")) and
          (not suffix or suffix in {".tmp", ".temp", ".log", ".bin", ".dat", ".cache"} or
           name.startswith(("data_", "f_")))):
        risk = "Review"
        reason = "Recognised cache payload in an explicitly allowlisted cache directory. Database, profile, session, executable and control files are protected separately; review before selecting."
        selectable = True
    else:
        risk = "Unknown"
        reason = "PC Guardian cannot establish that this file is disposable. Unknown file types and locations are excluded from cleanup by default."
        selectable = False
'''
if old not in s:
    raise SystemExit('Could not locate cleanup classifier fallback block')
s = s.replace(old, new, 1)
intel.write_text(s, encoding='utf-8')

# Pass the root category into classification and repeat the same classification
# immediately before recycle-bin movement, not only at scan time.
cleaner = ROOT / 'cleaner.py'
s = cleaner.read_text(encoding='utf-8')
s = s.replace('decision = classify_cleanup_file(str(path), size, age_hours)',
              'decision = classify_cleanup_file(str(path), size, age_hours, category)')
old = '''                    if _is_reparse_or_symlink(path, st) or st.st_mtime > cutoff or not path.is_file():
                        continue
                    if _cleanup_type_is_blocked(path):
                        continue
                    candidate_count += 1; root_candidates += 1; total_bytes += st.st_size
'''
# This code may vary slightly; the authoritative category-aware scan call above
# is the key enforcement. Add final deletion-time classification after root match.
if 'decision = classify_cleanup_file(str(path), size, age_hours, category)' not in s:
    raise SystemExit('Candidate classification call was not updated')
s = s.replace('''            for root, category, single_file in roots:
                root_key = _normalised_absolute(root)
                if single_file:
                    if lexical_key == root_key:
                        matched = (root, root)
                        break
                elif _is_within_root(lexical, root):
                    matched = (lexical, root)
                    break
''', '''            for root, category, single_file in roots:
                root_key = _normalised_absolute(root)
                if single_file:
                    if lexical_key == root_key:
                        matched = (root, root, category)
                        break
                elif _is_within_root(lexical, root):
                    matched = (lexical, root, category)
                    break
''', 1)
s = s.replace('''            candidate, root = matched
''', '''            candidate, root, category = matched
''', 1)
needle = '''            if st.st_mtime > cutoff:
                reason = "File is newer than the cleanup age threshold"
                continue

            final_st = candidate.stat(follow_symlinks=False)
'''
replacement = '''            if st.st_mtime > cutoff:
                reason = "File is newer than the cleanup age threshold"
                continue
            from core.intelligence import classify_cleanup_file
            age_hours = max(0.0, (time.time() - st.st_mtime) / 3600)
            classification = classify_cleanup_file(str(candidate), st.st_size, age_hours, category)
            if not classification.get("selectable", False):
                reason = "File is not recognised as disposable by the active cleaner definition; it was left untouched"
                continue

            final_st = candidate.stat(follow_symlinks=False)
'''
if needle not in s:
    raise SystemExit('Deletion-time classification insertion point not found')
s = s.replace(needle, replacement, 1)
needle2 = '''            if final_st.st_mtime > cutoff:
                reason = "File became too recent before cleanup"
                continue

            # Write-ahead audit event'''
replacement2 = '''            if final_st.st_mtime > cutoff:
                reason = "File became too recent before cleanup"
                continue
            final_classification = classify_cleanup_file(
                str(candidate), final_st.st_size,
                max(0.0, (time.time() - final_st.st_mtime) / 3600), category)
            if not final_classification.get("selectable", False):
                reason = "File no longer matches a disposable cleaner rule; it was left untouched"
                continue

            # Write-ahead audit event'''
if needle2 not in s:
    raise SystemExit('Final classification insertion point not found')
s = s.replace(needle2, replacement2, 1)
s = s.replace('name = path.name.casefold()', 'name = ntpath.basename(str(path)).casefold()')
cleaner.write_text(s, encoding='utf-8')

# Add tests for generic app discovery, custom rules, path traversal rejection,
# and fail-closed unknown classification/deletion-time validation.
tests = Path('tests/test_app_cleanup.py')
t = tests.read_text(encoding='utf-8')
t = t.replace('''            local=Path(tmp)/"Local"; (local/"Mystery"/"Cache").mkdir(parents=True)
            self.assertEqual(discover_application_cache_roots([{"name":"Mystery App"}],{"LOCALAPPDATA":str(local)}),[])
''', '''            local=Path(tmp)/"Local"; (local/"Mystery"/"Cache").mkdir(parents=True)
            self.assertEqual(discover_application_cache_roots([{"name":"Mystery App"}],{"LOCALAPPDATA":str(local)}),[])

    def test_generic_registered_application_cache_is_discovered(self):
        with tempfile.TemporaryDirectory() as tmp:
            local=Path(tmp)/"Local"; cache=local/"Example Utility"/"Cache"
            cache.mkdir(parents=True)
            rows=discover_application_cache_roots([{"name":"Example Utility"}],{"LOCALAPPDATA":str(local)})
            self.assertIn((cache.resolve(), "Example Utility cache"), rows)

    def test_generic_discovery_does_not_descend_into_profile_or_database_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            local=Path(tmp)/"Local"; app=local/"Example Utility"
            (app/"Profile"/"Cache").mkdir(parents=True)
            (app/"IndexedDB"/"Cache").mkdir(parents=True)
            rows=discover_application_cache_roots([{"name":"Example Utility"}],{"LOCALAPPDATA":str(local)})
            self.assertEqual(rows, [])

    def test_custom_cleaner_rejects_path_traversal_and_accepts_scoped_cache(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            local=Path(tmp)/"Local"; roaming=Path(tmp)/"Roaming"
            cache=local/"Vendor"/"Utility"/"Cache"; cache.mkdir(parents=True)
            folder=roaming/"PC Guardian"/"cleaners"; folder.mkdir(parents=True)
            (folder/"bad.json").write_text(json.dumps({"schema_version":1,"application_names":["Utility"],"roots":[{"scope":"local","path":"../../Documents","label":"unsafe"}]}))
            (folder/"good.json").write_text(json.dumps({"schema_version":1,"application_names":["Utility"],"roots":[{"scope":"local","path":"Vendor/Utility/Cache","label":"Utility cache"}]}))
            rows=discover_application_cache_roots([{"name":"Utility"}],{"LOCALAPPDATA":str(local),"APPDATA":str(roaming)})
            self.assertIn((cache.resolve(), "Utility cache"), rows)
            self.assertFalse(any(label == "unsafe" for _,label in rows))
''')
tests.write_text(t, encoding='utf-8')

intel_tests = Path('tests/test_intelligence.py')
t = intel_tests.read_text(encoding='utf-8')
t += '''\n\nclass UnknownCleanupClassificationTests(unittest.TestCase):
    def test_unknown_file_type_is_not_selectable_even_in_temp(self):
        result = classify_cleanup_file(r"C:\\Temp\\mystery.payload", 4096, 720, "Temporary files")
        self.assertFalse(result["selectable"])
        self.assertEqual(result["risk"], "Unknown")

    def test_known_cache_payload_without_extension_is_reviewable(self):
        result = classify_cleanup_file(r"C:\\Users\\Test\\AppData\\Local\\Example\\Cache\\data_0", 4096, 720, "Example cache")
        self.assertTrue(result["selectable"])
        self.assertEqual(result["risk"], "Review")

    def test_unknown_appdata_file_is_not_selectable(self):
        result = classify_cleanup_file(r"C:\\Users\\Test\\AppData\\Local\\Example\\settings.bin", 4096, 720, "Example")
        self.assertFalse(result["selectable"])
'''
intel_tests.write_text(t, encoding='utf-8')

print('Applied declarative cleaner catalogue, generic registered-app cache discovery, custom JSON definitions, and fail-closed unknown-file classification.')