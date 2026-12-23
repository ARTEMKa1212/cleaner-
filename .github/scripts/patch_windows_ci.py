from pathlib import Path
import ntpath

root = Path("project/pg_review/PC_Guardian")

# The source module needs ntpath at runtime; importing it in this patcher alone
# does not add it to the target module's namespace.
cleaner_module = root / "core/cleaner.py"
cleaner_text = cleaner_module.read_text(encoding="utf-8")
if "import ntpath" not in cleaner_text:
    if "import os\n" not in cleaner_text:
        raise SystemExit("Could not locate os import in core/cleaner.py")
    cleaner_module.write_text(cleaner_text.replace("import os\n", "import os\nimport ntpath\n", 1), encoding="utf-8")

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
    "core/cleaner.py",
    '''            lexical = Path(os.path.abspath(str(supplied)))
            matched = None
            for root, category, is_single_file in roots:
                if is_single_file:
                    if lexical == root:
                        matched = (root, root)
                        break
                elif _is_within_root(lexical, root):
                    matched = (lexical, root)
                    break
''',
    '''            lexical = Path(os.path.abspath(str(supplied)))
            lexical_key = _normalised_absolute(lexical)
            matched = None
            for root, category, is_single_file in roots:
                root_key = _normalised_absolute(root)
                if is_single_file:
                    if lexical_key == root_key:
                        matched = (root, root)
                        break
                elif _is_within_root(lexical, root):
                    matched = (lexical, root)
                    break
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
test.write_text(text, encoding="utf-8")
print("Applied Windows path compatibility fixes.")
