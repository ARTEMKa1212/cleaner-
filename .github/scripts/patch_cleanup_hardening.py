from pathlib import Path
import re

root = Path("project/pg_review/PC_Guardian")
cleaner = root / "core/cleaner.py"
s = cleaner.read_text(encoding="utf-8")

# Browser/Electron/LevelDB lock files are stateful control files, not cache.
old = '    if name in _NEVER_CLEAN_NAMES:'
new = '''    if (name in {"lock", "current", "log", "log.old", "singletonlock",
                 "singletoncookie", "singletonsocket", "lockfile"} or
            name.endswith((".lock", ".lck", ".lockfile", "-lock"))):
        return True
    if name in _NEVER_CLEAN_NAMES:'''
if old not in s:
    raise SystemExit("Deletion type gate lock-file insertion point missing")
s = s.replace(old, new, 1)

# Audit writes are durable where possible and report failure to the caller.
audit_pattern = r'def _append_cleanup_audit\(record: dict\) -> None:.*?(?=\n\ndef _candidate_roots\(\):)'
audit_replacement = '''def _append_cleanup_audit(record: dict) -> bool:
    """Append and flush one local JSONL audit event; return False on any failure."""
    import json
    from core.app_paths import data_dir
    try:
        path = data_dir() / "cleanup_audit.jsonl"
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + chr(10))
            handle.flush()
            os.fsync(handle.fileno())
        return True
    except (OSError, TypeError, ValueError):
        return False
'''
s, n = re.subn(audit_pattern, audit_replacement, s, count=1, flags=re.S)
if n != 1:
    raise SystemExit("Could not replace cleanup audit logger")

delete_replacement = '''def delete_selected(paths, min_age_hours=24):
    """Recycle only scan-fingerprinted files after strict deletion-time revalidation."""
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

    required_identity = {"device", "inode", "size", "mtime_ns", "ctime_ns"}
    for entry in paths:
        raw = entry.get("path") if isinstance(entry, dict) else entry
        expected = entry.get("identity") if isinstance(entry, dict) else None
        record = {"timestamp": time.time(), "path": str(raw), "outcome": "skipped",
                  "scan_identity": expected, "current_identity": None}
        reason = None
        result_index = None
        try:
            supplied = Path(raw)
            if not supplied.is_absolute():
                reason = "Path must be absolute"
                continue
            if (not isinstance(expected, dict) or
                    not required_identity.issubset(expected) or
                    any(not isinstance(expected.get(k), int) or isinstance(expected.get(k), bool)
                        for k in required_identity)):
                reason = "Missing or invalid scan-time file identity; run a fresh cleanup scan"
                continue

            lexical = Path(os.path.abspath(str(supplied)))
            matched = None
            lexical_key = _normalised_absolute(lexical)
            for root, category, single_file in roots:
                root_key = _normalised_absolute(root)
                if single_file:
                    if lexical_key == root_key:
                        matched = (root, root)
                        break
                elif _is_within_root(lexical, root):
                    matched = (lexical, root)
                    break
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
            if current != expected:
                reason = "File changed or was replaced after the scan; run a new cleanup scan"
                continue
            if _is_reparse_or_symlink(candidate, st) or not candidate.is_file():
                reason = "Not a regular, non-reparse file"
                continue
            if _cleanup_type_is_blocked(candidate):
                reason = "Protected file type; PC Guardian will not clean executables, scripts, shortcuts or database/control files"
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
            if not candidate.is_file() or _cleanup_type_is_blocked(candidate):
                reason = "File type or file attributes changed before cleanup"
                continue
            if final_st.st_mtime > cutoff:
                reason = "File became too recent before cleanup"
                continue

            # Write-ahead audit event: if this cannot be recorded, do not move the file.
            intent = dict(record)
            intent["outcome"] = "pending"
            intent["reason"] = "Validated; Recycle Bin operation is about to start"
            if not _append_cleanup_audit(intent):
                reason = "Audit log is unavailable; file was left untouched"
                continue

            _move_to_recycle_bin(candidate)
            record["outcome"] = "recycled"
            record["reason"] = "Moved to Windows Recycle Bin (recoverable until emptied)"
            results.append((raw, True, "Moved to Recycle Bin"))
            result_index = len(results) - 1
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
                result_index = len(results) - 1
            if not _append_cleanup_audit(record):
                warning = "WARNING: final audit event could not be written; the write-ahead event may be the only record"
                if result_index is not None:
                    path, ok, message = results[result_index]
                    results[result_index] = (path, ok, f"{message}; {warning}")
    return results
'''
s, n = re.subn(r'def delete_selected\(paths, min_age_hours=24\):.*?(?=\n\ndef recycle_bin_status\(\):)', delete_replacement, s, count=1, flags=re.S)
if n != 1:
    raise SystemExit("Could not replace cleanup deletion function")
cleaner.write_text(s, encoding="utf-8")

# Mirror the control-file gate in the candidate classifier, before files can be selected.
intel = root / "core/intelligence.py"
t = intel.read_text(encoding="utf-8")
old = 'name in {"lock", "current", "log", "log.old"} or'
new = '''name in {"lock", "current", "log", "log.old", "singletonlock",
                  "singletoncookie", "singletonsocket", "lockfile"} or
        name.endswith((".lock", ".lck", ".lockfile", "-lock")) or'''
if old not in t:
    raise SystemExit("Classifier database-control insertion point missing")
t = t.replace(old, new, 1)
intel.write_text(t, encoding="utf-8")

# Require original scan rows in the UI; never fall back to path-only deletion.
ui = root / "ui/main_window.py"
u = ui.read_text(encoding="utf-8")
old = '''        selected = [row for row in getattr(self, "cleanup_all_rows", []) if row.get("path") in self.cleanup_selected_paths]
        paths = sorted(self.cleanup_selected_paths)
'''
new = '''        selected = [row for row in getattr(self, "cleanup_all_rows", []) if row.get("path") in self.cleanup_selected_paths]
        paths = sorted(self.cleanup_selected_paths)
        if len(selected) != len(paths) or any(not isinstance(row.get("identity"), dict) for row in selected):
            QMessageBox.warning(self, "Cleanup scan expired", "The selected list is missing original scan-time file identities. Run a new cleanup scan before deleting anything.")
            return
'''
if old not in u:
    raise SystemExit("UI selected-row identity check insertion point missing")
u = u.replace(old, new, 1)
old = '        self.run_worker(lambda:delete_selected(selected), finished)'
if old not in u:
    raise SystemExit("UI deletion call with scan rows not found")
# Keep the identity-bearing rows as the sole deletion input.
u = u.replace(old, '        self.run_worker(lambda:delete_selected(selected), finished)', 1)
# Surface audit-log warnings even when the Recycle Bin move succeeded.
needle = '            message = f"{success_label}: {deleted}\\nFailed/skipped: {len(failed)}"'
replacement = '''            message = f"{success_label}: {deleted}\\nFailed/skipped: {len(failed)}"
            audit_warnings = [x for x in results if "audit" in x[2].casefold()]
            if audit_warnings:
                message += f"\\n\\nAudit log warning: {len(audit_warnings)} item(s) need attention. Review the cleanup audit log before continuing."'''
if needle not in u:
    raise SystemExit("UI cleanup result message insertion point missing")
u = u.replace(needle, replacement, 1)
ui.write_text(u, encoding="utf-8")

# Update regression tests to supply fingerprints as if they came from the scan.
helper = '''\n\ndef _scan_entry(path):\n    from core.cleaner import _file_identity\n    return {"path": str(path), "identity": _file_identity(Path(path).stat(follow_symlinks=False))}\n'''
for rel in ("tests/test_cleaner_safety.py", "tests/test_cleaner_deep.py"):
    p = root / rel
    text = p.read_text(encoding="utf-8")
    if "def _scan_entry(path):" not in text:
        # Add helper after the import block and before the first test class.
        match = re.search(r'\nclass ', text)
        if not match:
            raise SystemExit(f"No test class found in {rel}")
        text = text[:match.start()] + helper + text[match.start():]
    text = re.sub(r'(cleaner\.)?delete_selected\(\[str\((\w+)\)\]\)',
                   lambda m: (m.group(1) or "") + "delete_selected([_scan_entry(" + m.group(2) + ")])", text)
    text = re.sub(r'cleaner\.delete_selected\(\[str\((\w+)\),\s*str\((\w+)\)\]\)',
                   lambda m: "cleaner.delete_selected([_scan_entry(" + m.group(1) + "), _scan_entry(" + m.group(2) + ")])", text)
    # Existing audit test callback must return True after storing the event.
    text = text.replace('side_effect=records.append', 'side_effect=lambda record: (records.append(record) or True)')
    if rel == "tests/test_cleaner_safety.py":
        text = text.replace('self.assertEqual(len(records), 1)', 'self.assertEqual(len(records), 2)')
        text = text.replace('self.assertEqual(records[0]["outcome"], "recycled")', 'self.assertEqual(records[0]["outcome"], "pending")\\n            self.assertEqual(records[1]["outcome"], "recycled")')
        text = text.replace('self.assertIn("scan_identity", records[0]); self.assertIn("current_identity", records[0])', 'self.assertIn("scan_identity", records[1]); self.assertIn("current_identity", records[1])')
    p.write_text(text, encoding="utf-8")

tests = root / "tests/test_cleaner_safety.py"
tt = tests.read_text(encoding="utf-8")
if "class CleanupIdentityAndAuditFailureTests" not in tt:
    tt += r'''

class CleanupIdentityAndAuditFailureTests(unittest.TestCase):
    def test_path_only_caller_is_rejected_without_deleting(self):
        from core import cleaner
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Cache"; root.mkdir()
            target = root / "old.tmp"; target.write_text("keep")
            old = time.time() - 48 * 3600; os.utime(target, (old, old))
            with patch.object(cleaner, "_candidate_roots", return_value=[(root, "Test")]), \
                 patch.object(cleaner, "_move_to_recycle_bin") as move, \
                 patch.object(cleaner, "_append_cleanup_audit", return_value=True):
                result = cleaner.delete_selected([str(target)])
            self.assertFalse(result[0][1])
            self.assertIn("scan-time file identity", result[0][2])
            move.assert_not_called()
            self.assertTrue(target.exists())

    def test_audit_write_ahead_failure_blocks_recycle_bin_operation(self):
        from core import cleaner
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Cache"; root.mkdir()
            target = root / "old.tmp"; target.write_text("keep")
            old = time.time() - 48 * 3600; os.utime(target, (old, old))
            entry = _scan_entry(target)
            with patch.object(cleaner, "_candidate_roots", return_value=[(root, "Test")]), \
                 patch.object(cleaner, "_move_to_recycle_bin") as move, \
                 patch.object(cleaner, "_append_cleanup_audit", return_value=False):
                result = cleaner.delete_selected([entry])
            self.assertFalse(result[0][1])
            self.assertIn("Audit log is unavailable", result[0][2])
            move.assert_not_called()
            self.assertTrue(target.exists())

    def test_lock_files_are_protected_by_classifier_and_deletion_gate(self):
        from core.cleaner import _cleanup_type_is_blocked
        from core.intelligence import classify_cleanup_file
        names = ("SingletonLock", "SingletonCookie", "SingletonSocket",
                 "LOCK", "CURRENT", "LOG", "LOG.old", "lockfile",
                 "session.lock", "database.lck", "cache-lock")
        for name in names:
            path = Path(r"C:\Users\Test\AppData\Local\Google\Chrome\User Data\Default") / name
            with self.subTest(name=name):
                self.assertTrue(_cleanup_type_is_blocked(path))
                result = classify_cleanup_file(str(path), 1024, 720)
                self.assertFalse(result["selectable"])
                self.assertEqual(result["risk"], "Protected")

    def test_successful_move_keeps_write_ahead_record_if_final_audit_fails(self):
        from core import cleaner
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Cache"; root.mkdir()
            target = root / "old.tmp"; target.write_text("data")
            old = time.time() - 48 * 3600; os.utime(target, (old, old))
            entry = _scan_entry(target)
            calls = []
            def audit(record):
                calls.append(record)
                return len(calls) == 1
            with patch.object(cleaner, "_candidate_roots", return_value=[(root, "Test")]), \
                 patch.object(cleaner, "_move_to_recycle_bin"), \
                 patch.object(cleaner, "_append_cleanup_audit", side_effect=audit):
                result = cleaner.delete_selected([entry])
            self.assertTrue(result[0][1])
            self.assertIn("final audit event could not be written", result[0][2])
            self.assertEqual(calls[0]["outcome"], "pending")
'''
    tests.write_text(tt, encoding="utf-8")

# Bump release metadata only after all patch checks have succeeded.
for rel in ("VERSION", "installer.iss"):
    p = root / rel
    text = p.read_text(encoding="utf-8")
    text = text.replace("0.9.46", "0.9.47")
    p.write_text(text, encoding="utf-8")

smoke = root / "scripts/windows_release_smoke.ps1"
smoke_text = smoke.read_text(encoding="utf-8")
if "PC_Guardian_Setup_0.9.46.exe" not in smoke_text:
    raise SystemExit("Expected v0.9.46 installer reference was not found in release smoke test")
smoke.write_text(smoke_text.replace("PC_Guardian_Setup_0.9.46.exe", "PC_Guardian_Setup_0.9.47.exe", 1), encoding="utf-8")

progress = root / "DEVELOPMENT_PROGRESS.md"
progress.write_text(progress.read_text(encoding="utf-8") + """

## v0.9.47 — Strict scan identity and write-ahead cleanup audit
- Path-only deletion requests are rejected; every selected item must carry the original scan-time identity.
- UI verifies every selected path maps to exactly one identity-bearing scan row before starting cleanup.
- Cleanup audit events are flushed to disk; a missing/unwritable audit log blocks the Recycle Bin operation.
- A write-ahead event is recorded before each destructive action; final audit failures are surfaced in cleanup results.
- Added protection for browser/Electron singleton locks and common lock-file naming variants in both classification and deletion-time checks.
- Regression tests cover path-only rejection, audit-write failure, lock-file protection and partial audit failures.
""", encoding="utf-8")

notes = root / "RELEASE_NOTES_v0.9.47.md"
notes.write_text("""# PC Guardian v0.9.47 — Strict cleanup identity and audit logging

- Cleanup now requires the original scan-time file fingerprint. Path-only or stale requests fail closed.
- The UI checks that every selected path maps to an identity-bearing scan row.
- A durable write-ahead audit record is required before a file is moved to the Windows Recycle Bin.
- Audit failures are surfaced to the user; no permanent-delete fallback is used.
- Browser/Electron singleton locks and common lock-file variants are protected in classification and again at deletion time.
- Added regression coverage for identity enforcement and audit failure handling.
""", encoding="utf-8")

print("Applied v0.9.47 strict identity, write-ahead audit, lock-file protection and regression tests.")
