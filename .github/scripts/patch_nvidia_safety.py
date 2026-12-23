from pathlib import Path
import re

root = Path("project/pg_review/PC_Guardian")
intelligence = root / "core/intelligence.py"
text = intelligence.read_text(encoding="utf-8")

old = '''    if is_nvidia_shader_cache and suffix not in {".bin", ".toc", ".cache"}:
        return {"risk": "Protected", "reason": "File is inside an NVIDIA shader-cache folder but has an unrecognised file type. PC Guardian will not offer it for cleanup without a verified cache-file format.", "selectable": False}
'''
new = '''    if is_nvidia_shader_cache:
        if suffix == ".nvph" and "/nvidia/dxcache/" in normal_path:
            return {"risk": "Protected", "reason": "Recognised NVIDIA driver-managed DirectX shader cache (.nvph). The driver can rebuild it, but PC Guardian excludes driver cache files from routine cleanup. Use NVIDIA's documented procedure if you intentionally need to clear it.", "selectable": False}
        return {"risk": "Protected", "reason": "File is inside an NVIDIA shader-cache folder but its format or exact role is not verified. PC Guardian will not offer driver-cache contents for routine cleanup.", "selectable": False}
'''
if old not in text:
    raise SystemExit("NVIDIA classification block not found")
text = text.replace(old, new, 1)

old = '''    elif suffix in {".tmp", ".temp", ".log", ".dmp"}:
'''
new = '''    elif suffix == ".dmp":
        risk = "Protected"
        reason = "Crash dumps can contain fragments of process memory and diagnostic data. PC Guardian protects them because they may be useful for troubleshooting and can contain sensitive information."
        selectable = False
    elif suffix == ".ldb":
        risk = "Protected"
        reason = "LevelDB table files are database storage, not ordinary disposable cache blobs. PC Guardian protects them from routine cleanup."
        selectable = False
    elif suffix in {".tmp", ".temp", ".log"}:
'''
if old not in text:
    raise SystemExit("Crash-dump classification block not found")
text = text.replace(old, new, 1)
intelligence.write_text(text, encoding="utf-8")

cleaner = root / "core/cleaner.py"
text = cleaner.read_text(encoding="utf-8")
old = '''    if any(marker in normal for marker in ("/nvidia/dxcache/", "/nvidia/glcache/")):
        if ntpath.splitext(str(path))[1].casefold() not in {".bin", ".toc", ".cache"}:
            return True
'''
new = '''    if any(marker in normal for marker in ("/nvidia/dxcache/", "/nvidia/glcache/")):
        return True
    if ntpath.splitext(str(path))[1].casefold() in {".dmp", ".ldb"}:
        return True
'''
if old not in text:
    raise SystemExit("NVIDIA deletion-time safety block not found")
text = text.replace(old, new, 1)
cleaner.write_text(text, encoding="utf-8")

tests = root / "tests/test_cleaner_safety.py"
text = tests.read_text(encoding="utf-8")
# The earlier patch added tests for the old policy (allowing selected NVIDIA
# cache extensions). Replace that obsolete test class with the stricter policy.
marker = "\\n\\nclass NvidiaShaderCacheSafetyTests(unittest.TestCase):"
if marker in text:
    text = text.split(marker, 1)[0]
text += '''

class NvidiaAndCrashDumpProtectionTests(unittest.TestCase):
    def test_nvph_is_recognised_as_nvidia_driver_cache_but_protected(self):
        from core.intelligence import classify_cleanup_file
        result = classify_cleanup_file(r"C:\\Users\\Test\\AppData\\Local\\NVIDIA\\DXCache\\shader.nvph", 1024, 72)
        self.assertFalse(result["selectable"])
        self.assertEqual(result["risk"], "Protected")
        self.assertIn("driver-managed", result["reason"])

    def test_unknown_nvidia_cache_type_remains_protected(self):
        from core.intelligence import classify_cleanup_file
        result = classify_cleanup_file(r"C:\\Users\\Test\\AppData\\Local\\NVIDIA\\DXCache\\unknown.dat", 1024, 72)
        self.assertFalse(result["selectable"])
        self.assertEqual(result["risk"], "Protected")

    def test_all_nvidia_driver_cache_files_are_blocked_at_deletion(self):
        from core.cleaner import _cleanup_type_is_blocked
        self.assertTrue(_cleanup_type_is_blocked(Path(r"C:\\Users\\Test\\AppData\\Local\\NVIDIA\\DXCache\\shader.nvph")))
        self.assertTrue(_cleanup_type_is_blocked(Path(r"C:\\Users\\Test\\AppData\\Local\\NVIDIA\\DXCache\\shader.bin")))

    def test_crash_dump_is_protected_at_classification_and_deletion(self):
        from core.intelligence import classify_cleanup_file
        from core.cleaner import _cleanup_type_is_blocked
        path = r"C:\\Users\\Test\\AppData\\Local\\Temp\\app.dmp"
        result = classify_cleanup_file(path, 1024, 720)
        self.assertFalse(result["selectable"])
        self.assertEqual(result["risk"], "Protected")
        self.assertTrue(_cleanup_type_is_blocked(Path(path)))

    def test_leveldb_table_files_are_protected(self):
        from core.intelligence import classify_cleanup_file
        from core.cleaner import _cleanup_type_is_blocked
        path = r"C:\\Users\\Test\\AppData\\Roaming\\Steam\\htmlcache\\000123.ldb"
        result = classify_cleanup_file(path, 1024, 720)
        self.assertFalse(result["selectable"])
        self.assertEqual(result["risk"], "Protected")
        self.assertTrue(_cleanup_type_is_blocked(Path(path)))
'''
tests.write_text(text, encoding="utf-8")
print("NVIDIA .nvph files are now correctly identified but excluded from routine cleanup; crash dumps are protected.")
