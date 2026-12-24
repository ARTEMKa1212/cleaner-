from pathlib import Path
import re

root = Path("project/pg_review/PC_Guardian")
cleaner = root / "core/cleaner.py"
s = cleaner.read_text(encoding="utf-8")

helper = '''def _file_identity(st) -> dict:
    """Fingerprint a file at scan time so later replacement/modification is detected."""
    return {
        "device": int(getattr(st, "st_dev", 0)),
        "inode": int(getattr(st, "st_ino", 0)),
        "size": int(getattr(st, "st_size", 0)),
        "mtime_ns": int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000))),
        "ctime_ns": int(getattr(st, "st_ctime_ns", int(st.st_ctime * 1_000_000_000))),
    }


def _append_cleanup_audit(record: dict) -> None:
    """Append one local JSONL audit event; logging failure never changes deletion policy."""
    import json
    from core.app_paths import data_dir
    try:
        with (data_dir() / "cleanup_audit.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + chr(10))
    except OSError:
        pass


'''
if "def _file_identity(st)" not in s:
    anchor = "def _candidate_roots():\n"
    if anchor not in s: raise SystemExit("Missing candidate-root insertion point")
    s = s.replace(anchor, helper + anchor, 1)

s = s.replace(
    'row = {"path": str(root), "size": st.st_size, "modified": st.st_mtime, "category": category}',
    'row = {"path": str(root), "size": st.st_size, "modified": st.st_mtime, "category": category, "identity": _file_identity(st)}')
s = s.replace(
    'row = {"path": str(path), "size": st.st_size, "modified": st.st_mtime, "category": category}',
    'row = {"path": str(path), "size": st.st_size, "modified": st.st_mtime, "category": category, "identity": _file_identity(st)}')

new_delete = '''def delete_selected(paths, min_age_hours=24):
    """Move selected scan candidates to the Recycle Bin after strict revalidation."""
    results = []
    cutoff = time.time() - max(0, min_age_hours) * 3600
    roots = []
    for raw_root, category in _candidate_roots():
        try:
            if _is_reparse_or_symlink(raw_root):
                continue
            root = Path(os.path.abspath(str(raw_root)))
            if root.is_dir():
                roots.append((root, category, False))
            elif root.is_file() and root.name.lower().startswith("thumbcache_") and root.suffix.lower() == ".db":
                roots.append((root, category, True))
        except OSError:
            continue

    for entry in paths:
        raw = entry.get("path") if isinstance(entry, dict) else entry
        expected = entry.get("identity") if isinstance(entry, dict) else None
        record = {"timestamp": time.time(), "path": str(raw), "outcome": "skipped",
                  "scan_identity": expected, "current_identity": None}
        reason = None
        try:
            supplied = Path(raw)
            if not supplied.is_absolute():
                reason = "Path must be absolute"
                continue
            lexical = Path(os.path.abspath(str(supplied)))
            lexical_key = _normalised_absolute(lexical)
            matched = None
            for root, category, single_file in roots:
                root_key = _normalised_absolute(root)
                if single_file:
                    if lexical_key == root_key:
                        matched = (root, root); break
                elif _is_within_root(lexical, root):
                    matched = (lexical, root); break
            if matched is None:
                reason = "Outside approved cache/temporary locations"
                continue
            candidate, root = matched
            if _contains_reparse_component(candidate, root):
                reason = "Symbolic-link and Windows reparse-point paths are not eligible for cleanup"
                continue
            st = candidate.stat(follow_symlinks=False)
            current = _file_identity(st)
            record["current_identity"] = current
            if expected is None:
                expected = current
                record["scan_identity"] = {"source": "delete-invocation (legacy caller)"}
            if current != expected:
                reason = "File changed or was replaced after the scan; run a new cleanup scan"
                continue
            if _is_reparse_or_symlink(candidate, st) or not candidate.is_file():
                reason = "Not a regular, non-reparse file"
                continue
            if _cleanup_type_is_blocked(candidate):
                reason = "Protected file type; PC Guardian will not clean executables, scripts, shortcuts or database files"
                continue
            if st.st_mtime > cutoff:
                reason = "File is newer than the cleanup age threshold"
                continue
            final_st = candidate.stat(follow_symlinks=False)
            final_identity = _file_identity(final_st)
            record["current_identity"] = final_identity
            if final_identity != expected or _is_reparse_or_symlink(candidate, final_st):
                reason = "File changed immediately before cleanup; run a new cleanup scan"
                continue
            if _cleanup_type_is_blocked(candidate):
                reason = "Protected file type at deletion time"
                continue
            _move_to_recycle_bin(candidate)
            record["outcome"] = "recycled"
            record["reason"] = "Moved to Windows Recycle Bin (recoverable until emptied)"
            results.append((raw, True, "Moved to Recycle Bin"))
            continue
        except FileNotFoundError:
            reason = "File no longer exists"
        except PermissionError as exc:
            record["error_type"] = type(exc).__name__
            record["winerror"] = getattr(exc, "winerror", None)
            reason = "File is locked or access was denied; it was skipped"
        except OSError as exc:
            record["error_type"] = type(exc).__name__
            record["errno"] = getattr(exc, "errno", None)
            record["winerror"] = getattr(exc, "winerror", None)
            reason = f"Filesystem/Recycle Bin operation failed; file was left in place: {exc}"
        except (ValueError, TypeError) as exc:
            record["error_type"] = type(exc).__name__
            reason = str(exc)
        finally:
            if reason is not None:
                record["reason"] = reason
                record["outcome"] = "failed" if record.get("error_type") else "skipped"
                results.append((raw, False, reason))
            _append_cleanup_audit(record)
    return results
'''
s, n = re.subn(r'def delete_selected\(paths, min_age_hours=24\):.*?(?=\n\ndef recycle_bin_status\(\):)', new_delete, s, count=1, flags=re.S)
if n != 1: raise SystemExit("Could not replace cleanup deletion function")
cleaner.write_text(s, encoding="utf-8")

ui = root / "ui/main_window.py"
u = ui.read_text(encoding="utf-8")
old = '        paths = sorted(self.cleanup_selected_paths)\n'
new = '        selected = [row for row in getattr(self, "cleanup_all_rows", []) if row.get("path") in self.cleanup_selected_paths]\n        paths = sorted(self.cleanup_selected_paths)\n'
if new not in u:
    if old not in u: raise SystemExit("Could not locate selected cleanup paths")
    u = u.replace(old, new, 1)
old_call = '        self.run_worker(lambda:delete_selected(paths), finished)'
if old_call in u:
    u = u.replace(old_call, '        self.run_worker(lambda:delete_selected(selected), finished)', 1)
elif 'self.run_worker(lambda:delete_selected(selected), finished)' not in u:
    raise SystemExit("Could not locate cleanup worker call")
ui.write_text(u, encoding="utf-8")

for rel in ("VERSION", "installer.iss"):
    p = root / rel
    t = p.read_text(encoding="utf-8").replace("0.9.43", "0.9.46").replace("0.9.45", "0.9.46")
    p.write_text(t, encoding="utf-8")

progress = root / "DEVELOPMENT_PROGRESS.md"
progress.write_text(progress.read_text(encoding="utf-8") + """

## v0.9.46 — Cleanup deletion revalidation and audit trail
- Scan candidates retain a device/inode, size, mtime_ns and ctime_ns fingerprint; the UI passes the original scan row to deletion.
- The deletion path rechecks identity, reparse points, approved-root containment, file type and age immediately before moving the file.
- Changed/replaced files fail closed. Locked/access-denied files are skipped; one failure does not stop later selected files.
- Each attempted action is appended to local cleanup_audit.jsonl with timestamp, path, outcome, reason and scan/current identity.
- Recovery remains the Windows Recycle Bin; no permanent-delete fallback was added.
- Regression tests cover changed files, locked-file partial cleanup, audit events and scan identity capture.
""", encoding="utf-8")

notes = root / "RELEASE_NOTES_v0.9.46.md"
notes.write_text("""# PC Guardian v0.9.46 — Cleanup deletion revalidation

- Scan-time file identity is retained and checked before cleanup; modified or replaced files are skipped.
- Locked, inaccessible, missing and failed files are reported without force-closing handles or stopping later cleanup items.
- Cleanup attempts are recorded in a local JSONL audit log.
- Files continue to move to the Windows Recycle Bin for recovery; no permanent-delete fallback exists.
- Added regression tests for revalidation, locked-file partial cleanup and audit events.
""", encoding="utf-8")

tests = root / "tests/test_cleaner_safety.py"
t = tests.read_text(encoding="utf-8")
if "class CleanupRevalidationAndAuditTests" not in t:
    t += '''

class CleanupRevalidationAndAuditTests(unittest.TestCase):
    def _candidate(self, path):
        from core.cleaner import _file_identity
        return {"path": str(path), "identity": _file_identity(path.stat(follow_symlinks=False))}

    def test_scan_identity_rejects_file_modified_after_scan(self):
        from core import cleaner
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Cache"; root.mkdir()
            target = root / "old.tmp"; target.write_text("original")
            old = time.time() - 48 * 3600; os.utime(target, (old, old))
            candidate = self._candidate(target); target.write_text("replacement content")
            with patch.object(cleaner, "_candidate_roots", return_value=[(root, "Test")]), \\
                 patch.object(cleaner, "_move_to_recycle_bin") as move, \\
                 patch.object(cleaner, "_append_cleanup_audit"):
                result = cleaner.delete_selected([candidate])
            self.assertFalse(result[0][1]); self.assertIn("changed or was replaced", result[0][2])
            move.assert_not_called(); self.assertTrue(target.exists())

    def test_locked_file_is_skipped_and_next_file_still_processed(self):
        from core import cleaner
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Cache"; root.mkdir()
            locked = root / "locked.tmp"; locked.write_text("locked")
            good = root / "good.tmp"; good.write_text("good")
            old = time.time() - 48 * 3600
            for item in (locked, good): os.utime(item, (old, old))
            entries = [self._candidate(locked), self._candidate(good)]
            def recycle(path):
                if path == locked: raise PermissionError("sharing violation")
            with patch.object(cleaner, "_candidate_roots", return_value=[(root, "Test")]), \\
                 patch.object(cleaner, "_move_to_recycle_bin", side_effect=recycle), \\
                 patch.object(cleaner, "_append_cleanup_audit"):
                results = cleaner.delete_selected(entries)
            self.assertEqual([r[1] for r in results], [False, True])
            self.assertIn("locked or access was denied", results[0][2]); self.assertTrue(locked.exists())

    def test_audit_records_success_outcome_and_identities(self):
        from core import cleaner
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Cache"; root.mkdir()
            target = root / "old.tmp"; target.write_text("data")
            old = time.time() - 48 * 3600; os.utime(target, (old, old))
            records = []
            with patch.object(cleaner, "_candidate_roots", return_value=[(root, "Test")]), \\
                 patch.object(cleaner, "_move_to_recycle_bin"), \\
                 patch.object(cleaner, "_append_cleanup_audit", side_effect=records.append):
                result = cleaner.delete_selected([self._candidate(target)])
            self.assertTrue(result[0][1]); self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["outcome"], "recycled")
            self.assertIn("scan_identity", records[0]); self.assertIn("current_identity", records[0])

    def test_scan_rows_include_file_identity(self):
        from core import cleaner
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Cache"; root.mkdir()
            target = root / "old.tmp"; target.write_text("data")
            old = time.time() - 48 * 3600; os.utime(target, (old, old))
            with patch.object(cleaner, "_candidate_roots", return_value=[(root, "Test")]):
                rows, total, meta = cleaner.find_cleanup_candidates(return_meta=True)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["identity"]["size"], target.stat().st_size)
            self.assertIn("mtime_ns", rows[0]["identity"])
'''
    tests.write_text(t, encoding="utf-8")

print("Applied cleanup deletion revalidation, locked-file handling, audit logging and regression tests.")
