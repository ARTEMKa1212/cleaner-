from pathlib import Path
import os

root = Path(os.environ.get("PCG_SOURCE", "project/pg_review/PC_Guardian"))
targets = {
    root / "VERSION": "0.9.52",
    root / "installer.iss": "0.9.52",
    root / "scripts/windows_release_smoke.ps1": "0.9.52",
}
for path, old in targets.items():
    if not path.is_file():
        raise SystemExit(f"Release metadata file missing: {path}")
    content = path.read_text(encoding="utf-8")
    if old not in content:
        raise SystemExit(f"Expected {old} release marker missing from {path}")
    path.write_text(content.replace(old, "0.9.53"), encoding="utf-8")

# Fail early, before expensive packaging, if the three release identifiers drift.
version = (root / "VERSION").read_text(encoding="utf-8").strip().replace("\\n", "")
installer = (root / "installer.iss").read_text(encoding="utf-8")
smoke = (root / "scripts/windows_release_smoke.ps1").read_text(encoding="utf-8")
if version != "0.9.53":
    raise SystemExit(f"Unexpected VERSION value: {version!r}")
if "PC_Guardian_Setup_0.9.53.exe" not in installer:
    raise SystemExit("Installer definition does not target the v0.9.53 filename")
if "PC_Guardian_Setup_0.9.53.exe" not in smoke:
    raise SystemExit("Installer smoke test does not target the v0.9.53 filename")
print("Release metadata aligned: VERSION, installer output and smoke test are all v0.9.53.")
