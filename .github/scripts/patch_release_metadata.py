from pathlib import Path
root = Path("project/pg_review/PC_Guardian")
p = root / "scripts/windows_release_smoke.ps1"
text = p.read_text(encoding="utf-8")
if "PC_Guardian_Setup_0.9.43.exe" not in text:
    raise SystemExit("Expected installer name was not found in release smoke test")
p.write_text(text.replace("PC_Guardian_Setup_0.9.43.exe", "PC_Guardian_Setup_0.9.46.exe", 1), encoding="utf-8")
print("Updated installer smoke test to v0.9.46.")
