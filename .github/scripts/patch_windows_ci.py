from pathlib import Path
import ntpath
root = Path("project/pg_review/PC_Guardian")
p = root / "core/cleaner.py"
text = p.read_text(encoding="utf-8")
old = '''def _normalised_absolute(path: Path) -> str:
    """Return a comparable absolute path using host OS path semantics."""
    return os.path.normcase(os.path.abspath(os.fspath(path))).rstrip("\\\\\\\\/")
'''
new = '''def _normalised_absolute(path: Path) -> str:
    """Return comparable absolute paths, including resolved Win32 long paths."""
    raw = os.fspath(path)
    if os.name == "nt":
        value = ntpath.normcase(ntpath.normpath(ntpath.abspath(raw)))
        if value.startswith("\\\\\\\\?\\\\unc\\\\"):
            value = "\\\\\\\\" + value[8:]
        elif value.startswith("\\\\\\\\?\\\\"):
            value = value[4:]
        return value.rstrip("\\\\\\\\/")
    return os.path.normcase(os.path.abspath(raw)).rstrip("\\\\\\\\/")
'''
if old not in text:
    raise SystemExit("normalization block mismatch")
p.write_text(text.replace(old,new,1), encoding="utf-8")
print("Updated Windows extended-path normalization.")
