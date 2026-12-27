from __future__ import annotations
import os
import shutil
from pathlib import Path

repo = Path(__file__).resolve().parents[2]
source = Path(os.environ["PCG_SOURCE"])
if not (source / "requirements.txt").is_file():
    raise SystemExit(f"PC Guardian source not found: {source}")

def replace_once(path: Path, old: str, new: str):
    text = path.read_text(encoding="utf-8")
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"Expected exactly one patch target in {path}: found {count}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")

# Audit finding: INetCache container.dat is an index/control file, not a cache blob.
intel = source / "core/intelligence.py"
replace_once(
    intel,
    '''    while "//" in normal_path:
        normal_path = normal_path.replace("//", "/")
    is_nvidia_shader_cache = any(marker in normal_path for marker in (
''',
    '''    while "//" in normal_path:
        normal_path = normal_path.replace("//", "/")
    # INetCache container.dat is cache index/control state, not disposable content.
    if name == "container.dat" and "/inetcache/ie/" in normal_path:
        return {"risk": "Protected", "reason": "Windows Internet Cache index/control file. It tracks cache-container state and is not an ordinary cached web resource; PC Guardian protects it from routine cleanup.", "selectable": False}
    is_nvidia_shader_cache = any(marker in normal_path for marker in (
''',
)
replace_once(
    intel,
    '''    return {"risk": risk, "reason": reason, "selectable": selectable}
''',
    '''    if risk == "Review":
        category_name = str(category or "").strip().casefold()
        app_cache_reasons = {
            "overwolf cache": (
                "Overwolf's embedded-browser cache (web resources and cached overlay content). "
                "The application can usually rebuild it; clearing may make overlays or the client "
                "reload content on next launch. This does not uninstall Overwolf or remove game files. "
                "Close Overwolf and related games before cleanup."
            ),
            "epic games launcher web cache": (
                "Epic Games Launcher's embedded web cache (launcher interface and web resources). "
                "The launcher can rebuild these files; its pages may reload and you may need to sign "
                "in again. This does not remove installed games or game saves. Close Epic Games "
                "Launcher before cleanup."
            ),
            "riot client cache": (
                "Riot Client's launcher cache (interface and web resources). The client can rebuild "
                "these files; launcher content may reload after cleanup. This does not remove games, "
                "game settings or account data. Close Riot Client and League of Legends before cleanup."
            ),
            "telegram desktop cache": (
                "Telegram Desktop's cached media and temporary client content. Removing cache files "
                "does not delete cloud chats or your account, but media may need to be downloaded "
                "again. Close Telegram Desktop before cleanup."
            ),
            "windows internet cache": (
                "Windows Internet Cache content. Cached web resources can generally be downloaded "
                "again, but index and control files are protected separately. Review the exact path "
                "and close applications using the cache before cleanup."
            ),
        }
        if category_name in app_cache_reasons:
            reason = app_cache_reasons[category_name]
    return {"risk": risk, "reason": reason, "selectable": selectable}
''',
)

# Add independent regression tests without replacing the existing test suite.
shutil.copy2(repo / ".github/payload/test_audit_cache_explanations_v0111.py",
             source / "tests/test_audit_cache_explanations.py")

# Keep product, installer, release metadata and Windows smoke-test paths in sync.
smoke = source / "scripts/windows_release_smoke.ps1"
replace_once(smoke, "PC_Guardian_Setup_0.11.0.exe", "PC_Guardian_Setup_0.11.1.exe")
replace_once(source / "VERSION", "0.11.0\n", "0.11.1\n")
replace_once(source / "installer.iss", '#define AppVersion "0.11.0"',
             '#define AppVersion "0.11.1"')
readme = source / "README.md"
readme_text = readme.read_text(encoding="utf-8")
readme_text = readme_text.replace("## Additional maintenance tools (v0.11.0)",
                                  "## Additional maintenance tools (v0.11.1)")
readme.write_text(readme_text, encoding="utf-8")
shutil.copy2(repo / ".github/payload/RELEASE_NOTES_v0.11.1.md",
             source / "RELEASE_NOTES_v0.11.1.md")
