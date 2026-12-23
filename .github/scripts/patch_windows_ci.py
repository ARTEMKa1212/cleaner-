from pathlib import Path

root = Path("project/pg_review/PC_Guardian")

def replace(path, old, new):
    target = root / path
    text = target.read_text(encoding="utf-8")
    if old not in text:
        raise SystemExit(f"Expected source block not found in {path}; refusing a partial patch")
    target.write_text(text.replace(old, new, 1), encoding="utf-8")

replace(
    "core/cleaner.py",
    '''def _is_within_root(candidate: Path, root: Path) -> bool:
    try:
        return candidate != root and root in candidate.parents
    except (OSError, ValueError):
        return False
''',
    '''def _normalised_absolute(path: Path) -> str:
    """Return a comparable absolute path using host OS path semantics."""
    return os.path.normcase(os.path.abspath(os.fspath(path))).rstrip("\\\\\\\\/")


def _is_within_root(candidate: Path, root: Path) -> bool:
    """Check containment with Windows case-insensitive path semantics."""
    try:
        candidate_text = _normalised_absolute(candidate)
        root_text = _normalised_absolute(root)
        if candidate_text == root_text:
            return False
        return os.path.commonpath((candidate_text, root_text)) == root_text
    except (OSError, ValueError):
        return False
''',
)

replace(
    "core/full_scan.py",
    '''    drive_details=discover_fixed_drives(with_types=True) if roots is None else [
        (_windows_volume_details(str(Path(x))) if os.name == "nt" else {"root":str(Path(x)),"drive_type":"Supplied path","volume_label":"Test/custom path","filesystem":"Unknown","serial_number":None,"total_bytes":None,"free_bytes":None}) for x in roots]
''',
    '''    # Explicit roots are caller-supplied scan targets, not discovered Windows
    # volumes. Keep their metadata deterministic on every platform; native
    # volume discovery is used only when roots=None.
    drive_details=discover_fixed_drives(with_types=True) if roots is None else [
        {"root":str(Path(x)),"drive_type":"Supplied path","volume_label":"Test/custom path","filesystem":"Unknown","serial_number":None,"total_bytes":None,"free_bytes":None} for x in roots]
''',
)

test = root / "tests/test_full_scan.py"
text = test.read_text(encoding="utf-8")
text = text.replace("if Path(path) == protected:", "if Path(_display_scan_path(path)) == protected:")
text = text.replace("if Path(path) == broken:", "if Path(_display_scan_path(path)) == broken:")
text = text.replace("if Path(path) == vanished:", "if Path(_display_scan_path(path)) == vanished:")
text = text.replace("path = Path(path)\n                if path == denied:", "path = Path(_display_scan_path(path))\n                if path == denied:")
text = text.replace("path = Path(path)\n                if Path(path) == denied:", "path = Path(_display_scan_path(path))\n                if path == denied:")
test.write_text(text, encoding="utf-8")
print("Applied Windows path compatibility fixes to extracted source and tests.")
