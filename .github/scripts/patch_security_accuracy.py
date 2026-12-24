from pathlib import Path
import re

root = Path("project/pg_review/PC_Guardian")

# Keep the local cleanup audit bounded and refuse symlink/reparse log targets.
cleaner = root / "core/cleaner.py"
s = cleaner.read_text(encoding="utf-8")
old = '''        path = data_dir() / "cleanup_audit.jsonl"
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + chr(10))
            handle.flush()
            os.fsync(handle.fileno())
        return True'''
new = '''        path = data_dir() / "cleanup_audit.jsonl"
        backups = [path.with_name(path.name + f".{i}") for i in (1, 2, 3)]
        for candidate in [path, *backups]:
            if candidate.exists() or candidate.is_symlink():
                if _is_reparse_or_symlink(candidate) or not candidate.is_file():
                    return False
        # Retain three rotated logs, each up to roughly 5 MiB. Rotation failure
        # blocks cleanup rather than silently discarding the audit trail.
        if path.exists() and path.stat().st_size >= 5 * 1024 * 1024:
            if backups[2].exists():
                backups[2].unlink()
            for index in (1, 0):
                if backups[index].exists():
                    os.replace(backups[index], backups[index + 1])
            os.replace(path, backups[0])
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + chr(10))
            handle.flush()
            os.fsync(handle.fileno())
        return True'''
if old not in s:
    raise SystemExit("Cleanup audit logger rotation insertion point missing")
s = s.replace(old, new, 1)
cleaner.write_text(s, encoding="utf-8")

# Defender's Start-MpScan cmdlet submits a scan; it does not prove the scan completed.
security = root / "core/security.py"
s = security.read_text(encoding="utf-8")
old = '"Microsoft Defender reports that the custom scan completed. Check Windows Security for full detection and quarantine history."'
new = '"Microsoft Defender accepted the custom scan request. This confirms initiation only; it does not confirm that the scan has finished. Check Windows Security for progress, detections and quarantine history."'
if old not in s:
    raise SystemExit("Defender custom-scan completion message not found")
s = s.replace(old, new, 1)
old = '"completed": True,\n                "message":'
new = '"completed": False, "started": True,\n                "message":'
if old not in s:
    raise SystemExit("Defender custom-scan completion flag not found")
s = s.replace(old, new, 1)
security.write_text(s, encoding="utf-8")

# Make the 250-executable inspection cap explicit instead of silently truncating.
investigation = root / "core/security_investigation.py"
s = investigation.read_text(encoding="utf-8")
old = '''    clean = clean[:250]
    if not clean: return {"available": platform.system()=="Windows", "items": [], "error": ""}
    encoded = base64.b64encode(json.dumps(clean).encode("utf-8")).decode("ascii")'''
new = '''    requested = len(clean)
    truncated = requested > 250
    clean = clean[:250]
    if not clean:
        return {"available": platform.system()=="Windows", "items": [], "error": "",
                "requested": 0, "inspected": 0, "truncated": False}
    encoded = base64.b64encode(json.dumps(clean).encode("utf-8")).decode("ascii")'''
if old not in s:
    raise SystemExit("Signature inspection cap insertion point missing")
s = s.replace(old, new, 1)
old = '    return _powershell_json(script, timeout=60)'
new = '''    result = _powershell_json(script, timeout=60)
    result.update({"requested": requested, "inspected": len(result.get("items", [])),
                   "truncated": truncated})
    return result'''
if old not in s:
    raise SystemExit("Signature inspection result insertion point missing")
s = s.replace(old, new, 1)
old = '''    return {"sources":sources,"signatures":signatures,"findings":findings,
            "defender_detections":threats,"services_available":services["available"],
            "tasks_available":tasks["available"]}'''
new = '''    return {"sources":sources,"signatures":signatures,"findings":findings,
            "signature_scan_truncated": bool(signatures.get("truncated", False)),
            "defender_detections":threats,"services_available":services["available"],
            "tasks_available":tasks["available"]}'''
if old not in s:
    raise SystemExit("Security report metadata insertion point missing")
s = s.replace(old, new, 1)
investigation.write_text(s, encoding="utf-8")

# Surface both limitations in the Security Centre rather than implying completion.
ui = root / "ui/main_window.py"
u = ui.read_text(encoding="utf-8")
old = '''        detections = report["defender_detections"]
        threat_text = (f"Defender detections returned: {len(detections['items'])}"
                       if detections["available"] else "Defender detection history unavailable: "+detections["error"])
        self.security_info.setPlainText('''
new = '''        detections = report["defender_detections"]
        threat_text = (f"Defender detections returned: {len(detections['items'])}"
                       if detections["available"] else "Defender detection history unavailable: "+detections["error"])
        signature_limit = (f"WARNING: signature inspection checked {sig.get('inspected', len(sig['items'])):,} of "
                           f"{sig.get('requested', len(sig['items'])):,} executable references (250-item safety cap). "
                           "Some entries were not inspected.\\n"
                           if sig.get("truncated") else "")
        self.security_info.setPlainText('''
if old not in u:
    raise SystemExit("Security Centre summary insertion point missing")
u = u.replace(old, new, 1)
old = '''            f"Signature inspection: {'available' if sig['available'] else sig['error']}\\n"
            f"{threat_text}\\n"'''
new = '''            f"Signature inspection: {'available' if sig['available'] else sig['error']}\\n"
            f"{signature_limit}"
            f"{threat_text}\\n"'''
if old not in u:
    raise SystemExit("Security Centre signature-limit display insertion point missing")
u = u.replace(old, new, 1)

old = '            self.security_info.setPlainText(result.get("message", "Scan finished without a detailed result."))'
new = '            self.security_info.setPlainText(result.get("message", "Defender returned no detailed scan status."))'
if old not in u:
    raise SystemExit("Defender result fallback text not found")
u = u.replace(old, new, 1)
old_details = '                self.security_info.append("\\n\\nAdvanced scan response:\\n" + result["details"])'
new_details = '                self.security_info.append("\\n\\nRecent Defender detection history (not attributed to this scan):\\n" + result["details"])'
if old_details not in u:
    raise SystemExit("Defender history display label not found")
u = u.replace(old_details, new_details, 1)

old = '''            if result.get("completed"):
                QMessageBox.information(self, "Defender scan finished", result["message"])
            else:
                QMessageBox.warning(self, "Defender scan could not complete", result.get("message", "Unknown error"))'''
new = '''            if result.get("started"):
                QMessageBox.information(self, "Defender scan started", result["message"])
            elif result.get("completed"):
                QMessageBox.information(self, "Defender scan finished", result["message"])
            else:
                QMessageBox.warning(self, "Defender scan could not start", result.get("message", "Unknown error"))'''
if old not in u:
    raise SystemExit("Defender scan completion dialog insertion point missing")
u = u.replace(old, new, 1)
u = u.replace("Microsoft Defender is scanning the selected location. This can take several minutes; keep PC Guardian open.",
              "Submitting the selected location to Microsoft Defender. The scan may continue after PC Guardian receives the start response.")
ui.write_text(u, encoding="utf-8")

# Regression tests for bounded audit rotation and accurate Defender/signature status.
tests = root / "tests/test_cleaner_safety.py"
t = tests.read_text(encoding="utf-8")
if "class CleanupAuditRotationTests" not in t:
    t += r'''

class CleanupAuditRotationTests(unittest.TestCase):
    def test_audit_log_rotates_and_writes_valid_jsonl(self):
        import json
        from core import cleaner, app_paths
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            log = directory / "cleanup_audit.jsonl"
            log.write_text("x" * (5 * 1024 * 1024), encoding="utf-8")
            with patch.object(app_paths, "data_dir", return_value=directory):
                self.assertTrue(cleaner._append_cleanup_audit({"outcome": "test"}))
            self.assertTrue(Path(str(log) + ".1").exists())
            lines = log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(json.loads(lines[-1])["outcome"], "test")
            self.assertLess(log.stat().st_size, 1024)

'''
    tests.write_text(t, encoding="utf-8")

tests = root / "tests/test_defender_custom.py"
t = tests.read_text(encoding="utf-8")
if "class DefenderCustomScanStatusTests" not in t:
    t += r'''

class DefenderCustomScanStatusTests(unittest.TestCase):
    @patch("platform.system", return_value="Windows")
    @patch("glob.glob", return_value=[r"C:\Defender\MpCmdRun.exe"])
    @patch("subprocess.run")
    def test_scan_request_is_not_reported_as_completed(self, run, _glob, _platform):
        from types import SimpleNamespace
        import tempfile
        from pathlib import Path
        run.return_value = SimpleNamespace(returncode=0, stdout='{"Scan":"Started"}', stderr="")
        with tempfile.TemporaryDirectory() as tmp:
            result = run_defender_custom_scan(tmp)
        self.assertTrue(result["available"])
        self.assertTrue(result["started"])
        self.assertFalse(result["completed"])
        self.assertIn("does not confirm", result["message"])

    @patch("platform.system", return_value="Windows")
    @patch("glob.glob", return_value=[r"C:\Defender\MpCmdRun.exe"])
    @patch("subprocess.run")
    def test_scan_start_failure_is_not_reported_as_started(self, run, _glob, _platform):
        from types import SimpleNamespace
        import tempfile
        run.return_value = SimpleNamespace(returncode=2, stdout="", stderr="Defender unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            result = run_defender_custom_scan(tmp)
        self.assertFalse(result.get("started", False))
        self.assertFalse(result["completed"])
        self.assertIn("Defender unavailable", result["message"])
'''
    tests.write_text(t, encoding="utf-8")

tests = root / "tests/test_security_investigation.py"
t = tests.read_text(encoding="utf-8")
if "class SignatureInspectionCompletenessTests" not in t:
    t += r'''

class SignatureInspectionCompletenessTests(unittest.TestCase):
    @patch("core.security_investigation._powershell_json", return_value={"available": True, "items": [], "error": ""})
    def test_signature_inspection_reports_250_item_cap(self, _):
        paths = [fr"C:\Apps\tool_{i}.exe" for i in range(260)]
        result = inspect_signatures(paths)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["requested"], 260)
        self.assertEqual(result["inspected"], 0)

    @patch("core.security_investigation._powershell_json", return_value={"available": True, "items": [], "error": ""})
    def test_signature_inspection_reports_complete_small_batch(self, _):
        result = inspect_signatures([r"C:\Apps\a.exe", r"C:\Apps\b.exe"])
        self.assertFalse(result["truncated"])
        self.assertEqual(result["requested"], 2)
'''
    tests.write_text(t, encoding="utf-8")

# Bump all release metadata from v0.9.47 to v0.9.48.
for rel in ("VERSION", "installer.iss"):
    p = root / rel
    text = p.read_text(encoding="utf-8").replace("0.9.47", "0.9.48")
    p.write_text(text, encoding="utf-8")

smoke = root / "scripts/windows_release_smoke.ps1"
smoke_text = smoke.read_text(encoding="utf-8")
if "PC_Guardian_Setup_0.9.47.exe" not in smoke_text:
    raise SystemExit("Expected v0.9.47 installer reference was not found in release smoke test")
smoke.write_text(smoke_text.replace("PC_Guardian_Setup_0.9.47.exe", "PC_Guardian_Setup_0.9.48.exe", 1), encoding="utf-8")

progress = root / "DEVELOPMENT_PROGRESS.md"
progress.write_text(progress.read_text(encoding="utf-8") + """

## v0.9.48 — Security scan status and bounded audit history
- Defender custom-scan responses now distinguish an accepted scan request from a completed scan; the UI no longer claims completion on initiation.
- Signature inspection reports when its 250-executable safety cap leaves references unchecked.
- Cleanup audit history rotates at 5 MiB and retains three backups; symlink/reparse log targets and rotation failures block cleanup.
- Added regression tests for scan-state semantics, signature truncation and audit rotation.
""", encoding="utf-8")

notes = root / "RELEASE_NOTES_v0.9.48.md"
notes.write_text("""# PC Guardian v0.9.48 — Security status accuracy and bounded audit logs

- Defender custom scans are reported as started when Windows accepts the request, not as completed.
- Security Centre warns when more than 250 executable references exist and some signature checks were not performed.
- Cleanup audit logs rotate at 5 MiB and retain three backups. Unsafe log paths or rotation failures block cleanup.
- Added regression tests for these behaviours.
""", encoding="utf-8")

print("Applied v0.9.48 security-status accuracy, signature-scan completeness and bounded audit history.")
