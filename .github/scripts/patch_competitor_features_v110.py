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
        raise SystemExit(f"Expected exactly one patch target in {path}: found {count}: {old[:120]!r}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


# Add regression tests as separate files, preserving the existing test suite.
for payload, target in [
    ("test_auto_cleanup_v0110.py", "tests/test_auto_cleanup.py"),
    ("test_downloads_triage_v0110.py", "tests/test_downloads_triage.py"),
    ("test_software_duplicates_v0110.py", "tests/test_software_duplicates.py"),
    ("test_startup_inventory_v0110.py", "tests/test_startup_inventory.py"),
    ("test_defender_status_v0110.py", "tests/test_defender_status.py"),
]:
    shutil.copy2(repo / ".github/payload" / payload, source / target)

# Strict automatic-clean classification. It is intentionally much narrower than
# manual review and excludes browser/app caches, shader caches, logs and downloads.
intelligence = source / "core/intelligence.py"
helper = r'''

AUTO_CLEAN_MIN_AGE_HOURS = 168


def is_automatic_cleanup_candidate(path: str, size: int, age_hours: float,
                                   category: str | None = None) -> bool:
    """Allow unattended cleanup only for a narrow, high-confidence file set."""
    if int(size or 0) <= 0 or float(age_hours or 0) < AUTO_CLEAN_MIN_AGE_HOURS:
        return False
    category_name = str(category or "").casefold()
    name = str(path).replace("\\", "/").rsplit("/", 1)[-1].casefold()
    suffix = ntpath.splitext(name)[1].casefold()
    assessment = classify_cleanup_file(path, size, age_hours, category)
    if not assessment.get("selectable", False):
        return False
    if category_name in {"temporary files", "windows temporary files"}:
        return suffix in {".tmp", ".temp"}
    if category_name == "windows thumbnail cache":
        return name.startswith("thumbcache_") and suffix == ".db"
    return False
'''
replace_once(intelligence,
    "\ndef classify_batch(items: list[dict], kind: str) -> list[dict]:\n",
    helper + "\ndef classify_batch(items: list[dict], kind: str) -> list[dict]:\n")

# Extend the scanner metadata and retain the strict auto-clean flag with each row.
cleaner = source / "core/cleaner.py"
replace_once(cleaner,
    "    reviewable_bytes = reviewable_candidates = protected_bytes = protected_candidates = 0\n",
    "    reviewable_bytes = reviewable_candidates = protected_bytes = protected_candidates = 0\n    auto_clean_bytes = auto_clean_candidates = 0\n")
old_account = '''    def account_candidate(path, size, modified, category):
        nonlocal reviewable_bytes, reviewable_candidates, protected_bytes, protected_candidates
        from core.intelligence import classify_cleanup_file
        age_hours = max(0.0, (time.time() - modified) / 3600)
        decision = classify_cleanup_file(str(path), size, age_hours, category)
        bucket = category_totals.setdefault(category, {"files": 0, "bytes": 0, "reviewable_files": 0, "reviewable_bytes": 0})
        bucket["files"] += 1; bucket["bytes"] += size
        if decision.get("selectable", False):
            reviewable_candidates += 1; reviewable_bytes += size
            bucket["reviewable_files"] += 1; bucket["reviewable_bytes"] += size
        else:
            protected_candidates += 1; protected_bytes += size
'''
new_account = '''    def account_candidate(path, size, modified, category):
        nonlocal reviewable_bytes, reviewable_candidates, protected_bytes, protected_candidates
        nonlocal auto_clean_bytes, auto_clean_candidates
        from core.intelligence import classify_cleanup_file, is_automatic_cleanup_candidate
        age_hours = max(0.0, (time.time() - modified) / 3600)
        decision = classify_cleanup_file(str(path), size, age_hours, category)
        auto_clean = is_automatic_cleanup_candidate(str(path), size, age_hours, category)
        bucket = category_totals.setdefault(category, {"files": 0, "bytes": 0, "reviewable_files": 0, "reviewable_bytes": 0, "auto_clean_files": 0, "auto_clean_bytes": 0})
        bucket["files"] += 1; bucket["bytes"] += size
        if decision.get("selectable", False):
            reviewable_candidates += 1; reviewable_bytes += size
            bucket["reviewable_files"] += 1; bucket["reviewable_bytes"] += size
        else:
            protected_candidates += 1; protected_bytes += size
        if auto_clean:
            auto_clean_candidates += 1; auto_clean_bytes += size
            bucket["auto_clean_files"] += 1; bucket["auto_clean_bytes"] += size
        return auto_clean
'''
replace_once(cleaner, old_account, new_account)
replace_once(cleaner,
    '''                    account_candidate(root, st.st_size, st.st_mtime, category)
                    serial += 1
                    row = {"path": str(root), "size": st.st_size, "modified": st.st_mtime, "category": category, "identity": _file_identity(st)}
''',
    '''                    auto_clean = account_candidate(root, st.st_size, st.st_mtime, category)
                    serial += 1
                    row = {"path": str(root), "size": st.st_size, "modified": st.st_mtime, "category": category, "identity": _file_identity(st), "auto_clean": auto_clean}
''')
replace_once(cleaner,
    '''                    account_candidate(path, st.st_size, st.st_mtime, category)
                    serial += 1
                    row = {"path": str(path), "size": st.st_size, "modified": st.st_mtime, "category": category, "identity": _file_identity(st)}
''',
    '''                    auto_clean = account_candidate(path, st.st_size, st.st_mtime, category)
                    serial += 1
                    row = {"path": str(path), "size": st.st_size, "modified": st.st_mtime, "category": category, "identity": _file_identity(st), "auto_clean": auto_clean}
''')
replace_once(cleaner,
    '''        "reviewable_candidates": reviewable_candidates,
        "reviewable_bytes": reviewable_bytes,
''',
    '''        "reviewable_candidates": reviewable_candidates,
        "reviewable_bytes": reviewable_bytes,
        "auto_clean_candidates": auto_clean_candidates,
        "auto_clean_bytes": auto_clean_bytes,
''')
replace_once(cleaner,
    '''        raw = entry.get("path") if isinstance(entry, dict) else entry
        expected = entry.get("identity") if isinstance(entry, dict) else None
''',
    '''        raw = entry.get("path") if isinstance(entry, dict) else entry
        expected = entry.get("identity") if isinstance(entry, dict) else None
        auto_only = bool(entry.get("auto_only")) if isinstance(entry, dict) else False
''')
replace_once(cleaner,
    '''            from core.intelligence import classify_cleanup_file
            age_hours = max(0.0, (time.time() - st.st_mtime) / 3600)
            classification = classify_cleanup_file(str(candidate), st.st_size, age_hours, category)
''',
    '''            from core.intelligence import classify_cleanup_file, is_automatic_cleanup_candidate
            age_hours = max(0.0, (time.time() - st.st_mtime) / 3600)
            classification = classify_cleanup_file(str(candidate), st.st_size, age_hours, category)
            if auto_only and not is_automatic_cleanup_candidate(str(candidate), st.st_size, age_hours, category):
                reason = "File no longer meets the strict automatic-clean criteria; it was left untouched"
                continue
''')
replace_once(cleaner,
    '''            if not final_classification.get("selectable", False):
                reason = "File no longer matches a disposable cleaner rule; it was left untouched"
                continue

            # Write-ahead audit event''',
    '''            if not final_classification.get("selectable", False):
                reason = "File no longer matches a disposable cleaner rule; it was left untouched"
                continue
            if auto_only and not is_automatic_cleanup_candidate(
                    str(candidate), final_st.st_size,
                    max(0.0, (time.time() - final_st.st_mtime) / 3600), category):
                reason = "File no longer meets the strict automatic-clean criteria; it was left untouched"
                continue

            # Write-ahead audit event''')

# Downloads triage: recommendations only, never automatic deletion.
storage = source / "core/storage.py"
replace_once(storage, "import hashlib, os\n", "import hashlib, os, time\n")
replace_once(storage,
    "    large, by_size, extension_stats, folder_stats = [], defaultdict(list), defaultdict(lambda: [0, 0]), defaultdict(lambda: [0, 0])\n    scanned = skipped = 0\n",
    "    large, by_size, extension_stats, folder_stats = [], defaultdict(list), defaultdict(lambda: [0, 0]), defaultdict(lambda: [0, 0])\n    downloads_review = []\n    downloads_review_truncated = False\n    scanned = skipped = 0\n")
replace_once(storage,
    '''                    row = {"path": str(path), "size": st.st_size, "modified": st.st_mtime}
                    if st.st_size >= min_bytes:
''',
    '''                    row = {"path": str(path), "size": st.st_size, "modified": st.st_mtime}
                    if root.name.casefold() == "downloads":
                        age_days = max(0.0, (time.time() - st.st_mtime) / 86400)
                        suffix = path.suffix.casefold()
                        if suffix in {".crdownload", ".part", ".partial", ".download"} and age_days >= 7:
                            kind, reason = "Incomplete download", "Partial download older than 7 days; confirm it is not an unfinished download you still need."
                        elif suffix in {".exe", ".msi", ".msix", ".appx", ".iso"} and age_days >= 30:
                            kind, reason = "Installer / disk image", "Old installer or disk image; keep it if you still need to install or repair the software."
                        elif suffix in {".zip", ".7z", ".rar", ".tar", ".gz", ".bz2"} and age_days >= 30:
                            kind, reason = "Archive", "Old archive; inspect its contents or keep it if it contains files you still need."
                        elif suffix == ".torrent" and age_days >= 30:
                            kind, reason = "Torrent metadata", "Torrent metadata is not itself proof of malware; scan related downloads and keep only if you still need it."
                        elif st.st_size >= 1024**3 and age_days >= 30:
                            kind, reason = "Large old download", "Large download not modified for at least 30 days; review before removing."
                        else:
                            kind = reason = ""
                        if kind:
                            if len(downloads_review) < 2000:
                                downloads_review.append({**row, "kind": kind, "reason": reason, "age_days": age_days})
                            else:
                                downloads_review_truncated = True
                    if st.st_size >= min_bytes:
''')
replace_once(storage,
    '''        "duplicate_groups":sorted(duplicates,key=lambda x:x["recoverable_if_one_copy_removed"],reverse=True),
        "extensions":''',
    '''        "duplicate_groups":sorted(duplicates,key=lambda x:x["recoverable_if_one_copy_removed"],reverse=True),
        "downloads_review":sorted(downloads_review,key=lambda x:(x["size"], x["age_days"]),reverse=True),
        "downloads_review_truncated": downloads_review_truncated,
        "extensions":''')

# Defender posture now reports PUA blocking and realtime-protection policy state.
security = source / "core/security.py"
replace_once(security,
    '    cmd = "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated,QuickScanAge,FullScanAge | ConvertTo-Json -Compress"\n',
    '''    cmd = ("$s=Get-MpComputerStatus -ErrorAction Stop; $p=Get-MpPreference -ErrorAction Stop; "
           "[pscustomobject]@{AntivirusEnabled=$s.AntivirusEnabled; "
           "RealTimeProtectionEnabled=$s.RealTimeProtectionEnabled; "
           "AntivirusSignatureLastUpdated=$s.AntivirusSignatureLastUpdated; "
           "QuickScanAge=$s.QuickScanAge; FullScanAge=$s.FullScanAge; "
           "PUAProtection=$p.PUAProtection; DisableRealtimeMonitoring=$p.DisableRealtimeMonitoring; "
           "DisableBehaviorMonitoring=$p.DisableBehaviorMonitoring; DisableIOAVProtection=$p.DisableIOAVProtection} "
           "| ConvertTo-Json -Compress")
''')

# Broaden read-only startup inventory beyond the basic Run keys and Startup folders.
startup = source / "core/startup.py"
old_keys = '''RUN_KEYS = [
 (winreg.HKEY_CURRENT_USER, r"Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKCU Run"),
 (winreg.HKEY_LOCAL_MACHINE, r"Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM Run"),
 (winreg.HKEY_LOCAL_MACHINE, r"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM Run 32-bit"),
]
'''
new_keys = '''RUN_KEYS = [
 (winreg.HKEY_CURRENT_USER, r"Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKCU Run"),
 (winreg.HKEY_LOCAL_MACHINE, r"Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM Run"),
 (winreg.HKEY_LOCAL_MACHINE, r"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM Run 32-bit"),
 (winreg.HKEY_CURRENT_USER, r"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKCU RunOnce"),
 (winreg.HKEY_LOCAL_MACHINE, r"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKLM RunOnce"),
 (winreg.HKEY_LOCAL_MACHINE, r"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKLM RunOnce 32-bit"),
 (winreg.HKEY_CURRENT_USER, r"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", "HKCU Explorer policy Run"),
 (winreg.HKEY_LOCAL_MACHINE, r"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", "HKLM Explorer policy Run"),
 (winreg.HKEY_LOCAL_MACHINE, r"Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Winlogon values"),
 (winreg.HKEY_LOCAL_MACHINE, r"Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows", "Windows AppInit / Load values"),
 (winreg.HKEY_LOCAL_MACHINE, r"System\\CurrentControlSet\\Control\\Session Manager", "Session Manager boot values"),
]
'''
replace_once(startup, old_keys, new_keys)
replace_once(startup,
    '''                        name, value, _ = winreg.EnumValue(key, i); i += 1
                        items.append({"name": name, "command": str(value), "location": label})
''',
    '''                        name, value, _ = winreg.EnumValue(key, i); i += 1
                        if isinstance(value, (list, tuple)):
                            command = "; ".join(str(part) for part in value if str(part).strip())
                        else:
                            command = str(value)
                        if command.strip():
                            items.append({"name": name, "command": command, "location": label})
''')

# Detect multiple registered versions of the same product, but never label them as removable.
software = source / "core/software.py"
software_helper = '''

def find_multiple_installed_versions(software=None):
    """Find possible duplicate application versions without assuming they are removable."""
    from collections import defaultdict
    ignored = ("visual c++", ".net", "runtime", "redistributable", "driver", "chipset", "windows update")
    groups = defaultdict(list)
    for item in software or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip()
        publisher = str(item.get("publisher", "")).strip()
        version = str(item.get("version", item.get("display_version", ""))).strip()
        if not name or not version or any(token in name.casefold() for token in ignored):
            continue
        groups[(name.casefold(), publisher.casefold())].append({**item, "version": version})
    results = []
    for (_name, _publisher), items in groups.items():
        versions = sorted({x["version"] for x in items}, key=str.casefold)
        if len(versions) > 1:
            results.append({"name": items[0].get("name", ""),
                            "publisher": items[0].get("publisher", ""),
                            "versions": versions, "entries": items, "count": len(items),
                            "assessment": "Possible parallel versions — verify before uninstalling"})
    return sorted(results, key=lambda x: (x["name"].casefold(), x["publisher"].casefold()))
'''
software.write_text(software.read_text(encoding="utf-8").rstrip() + software_helper, encoding="utf-8")

# UI: one-click cleanup for the strict subset, Downloads review, Defender Downloads scan,
# PUA status interpretation, and possible duplicate application versions.
ui = source / "ui/main_window.py"
replace_once(ui,
    "import os, time, json, subprocess, threading\n",
    "import os, time, json, subprocess, threading\nfrom pathlib import Path\n")
replace_once(ui,
    "from core.software import list_installed_software\n",
    "from core.software import list_installed_software, find_multiple_installed_versions\n")
replace_once(ui,
    '''                bar=QHBoxLayout(); self.clean_summary=QLabel("Run a cleanup scan to discover candidates."); bar.addWidget(self.clean_summary,1); delete=QPushButton("Clean selected files"); delete.setObjectName("primary"); delete.clicked.connect(self.clean_selected); bar.addWidget(delete); v.addLayout(bar)
''',
    '''                bar=QHBoxLayout(); self.clean_summary=QLabel("Run a cleanup scan to discover candidates."); bar.addWidget(self.clean_summary,1)
                self.clean_verified_btn=QPushButton("Clean verified temp files"); self.clean_verified_btn.setToolTip("Automatically clean only old temporary files and Windows thumbnail caches that pass strict safety checks. Other files are not included."); self.clean_verified_btn.clicked.connect(self.clean_verified_candidates); self.clean_verified_btn.setEnabled(False); bar.addWidget(self.clean_verified_btn)
                delete=QPushButton("Clean selected files"); delete.setObjectName("primary"); delete.clicked.connect(self.clean_selected); bar.addWidget(delete); v.addLayout(bar)
''')
replace_once(ui,
    "        self.cleanup_selected_paths = set()\n        # Rebuild category choices",
    "        self.cleanup_selected_paths = set()\n        self.cleanup_auto_selected_paths = set()\n        # Rebuild category choices")
replace_once(ui,
    '            assessment = classify_cleanup_file(path, x["size"], age)\n',
    '            assessment = classify_cleanup_file(path, x["size"], age, x.get("category"))\n')
replace_once(ui,
    '''            cell = QTableWidgetItem(assessment["risk"])
            cell.setToolTip(assessment["reason"] + "\\n\\nDouble-click this row for full file details.")
''',
    '''            cell = QTableWidgetItem("Auto-clean" if x.get("auto_clean") else assessment["risk"])
            cell.setToolTip(("High-confidence automatic-clean candidate. Requires a complete scan and is revalidated immediately before moving to the Recycle Bin.\\n\\n" if x.get("auto_clean") else "") + assessment["reason"] + "\\n\\nDouble-click this row for full file details.")
''')
replace_once(ui,
    '''        summary += f" · {self.cleanup_meta.get('protected_candidates', 0):,} protected entries cannot be selected"
        summary += " · files older than 24 hours · hover assessment for explanation"
''',
    '''        summary += f" · {self.cleanup_meta.get('protected_candidates', 0):,} protected entries cannot be selected"
        summary += f" · {self.cleanup_meta.get('auto_clean_candidates', 0):,} strict auto-clean candidates ({fmt_bytes(self.cleanup_meta.get('auto_clean_bytes', 0))})"
        summary += " · files older than 24 hours · hover assessment for explanation"
        if hasattr(self, "clean_verified_btn"):
            self.clean_verified_btn.setText(f"Clean verified temp files ({self.cleanup_meta.get('auto_clean_candidates', 0):,})")
            self.clean_verified_btn.setEnabled(bool(self.cleanup_meta.get("auto_clean_candidates", 0)))
''')
replace_once(ui,
    "    def clean_selected(self):\n",
    '''    def clean_verified_candidates(self):
        meta = getattr(self, "cleanup_meta", {})
        if (not meta.get("completed") or meta.get("cancelled") or meta.get("truncated") or
                meta.get("file_errors", 0) or meta.get("directory_errors", 0) or
                meta.get("process_inspection_failed")):
            QMessageBox.warning(
                self, "Automatic cleanup unavailable",
                "The cleanup scan was incomplete, truncated, or could not verify application process state. "
                "Run a complete scan before automatic cleanup. No files were selected."
            )
            return
        safe_rows = [row for row in getattr(self, "cleanup_all_rows", []) if row.get("auto_clean")]
        if not safe_rows:
            QMessageBox.information(self, "Nothing eligible", "No files met PC Guardian's strict automatic-clean criteria.")
            return
        self.cleanup_selected_paths = {row["path"] for row in safe_rows}
        self.cleanup_auto_selected_paths = set(self.cleanup_selected_paths)
        self._render_cleanup_page()
        self.clean_selected()

    def clean_selected(self):
''')
replace_once(ui,
    '''        selected = [row for row in getattr(self, "cleanup_all_rows", []) if row.get("path") in self.cleanup_selected_paths]
''',
    '''        auto_paths = getattr(self, "cleanup_auto_selected_paths", set())
        selected = [dict(row, auto_only=row.get("path") in auto_paths)
                    for row in getattr(self, "cleanup_all_rows", [])
                    if row.get("path") in self.cleanup_selected_paths]
''')
replace_once(ui,
    '''        warning = (f"Move {len(paths):,} selected files to the Windows Recycle Bin? "
                   "You can restore them from the Recycle Bin until it is emptied."
''',
    '''        automatic_count = sum(1 for row in selected if row.get("auto_only"))
        warning = (f"Move {len(paths):,} selected files to the Windows Recycle Bin? "
                   + (f"{automatic_count:,} were selected by strict automatic-clean rules. " if automatic_count else "")
                   + "You can restore them from the Recycle Bin until it is emptied."
''')
replace_once(ui,
    '                custom_scan=QPushButton("Scan a downloaded file or folder…"); custom_scan.clicked.connect(self.choose_defender_target); secbar.addWidget(custom_scan)\n',
    '                downloads_scan=QPushButton("Scan Downloads with Defender"); downloads_scan.clicked.connect(self.scan_downloads_with_defender); secbar.addWidget(downloads_scan)\n                custom_scan=QPushButton("Scan a downloaded file or folder…"); custom_scan.clicked.connect(self.choose_defender_target); secbar.addWidget(custom_scan)\n')
replace_once(ui,
    '''        self._software_items = [classify_software(x) for x in rows]
        self._table(self.software_table,[
''',
    '''        self._software_items = [classify_software(x) for x in rows]
        self._software_version_groups = find_multiple_installed_versions(rows)
        self._table(self.software_table,[
''')
replace_once(ui,
    '''        if self._software_items:
            self.software_table.selectRow(0)
        self.software_details.setPlainText(
            f"{len(self._software_items)} registered applications. Select an entry to inspect its uninstall metadata. "
            "Version numbers are displayed as registered by Windows; this build does not claim to know whether they are the latest."
        )
''',
    '''        self.software_details.setPlainText(
            f"{len(self._software_items)} registered applications. "
            f"{len(self._software_version_groups)} products have multiple registered versions. "
            "Multiple versions are only a review signal; runtimes, drivers and Windows components may need side-by-side versions."
        )
        if self._software_items:
            self.software_table.selectRow(0)
''')
replace_once(ui,
    '''            f"Reported size: {fmt_bytes(item.get('estimated_size_kb', 0)*1024) if item.get('estimated_size_kb') else 'Not reported'}",
        ]
        self.software_details.setPlainText("\\n".join(lines))
''',
    '''            f"Reported size: {fmt_bytes(item.get('estimated_size_kb', 0)*1024) if item.get('estimated_size_kb') else 'Not reported'}",
        ]
        duplicates = [group for group in getattr(self, "_software_version_groups", [])
                      if group["name"].casefold() == item["name"].casefold()
                      and group["publisher"].casefold() == item.get("publisher", "").casefold()]
        if duplicates:
            lines += ["", "POSSIBLE MULTIPLE VERSIONS"]
            for group in duplicates:
                lines.append(f"Versions registered: {', '.join(group['versions'])}")
                lines.append(group["assessment"])
        self.software_details.setPlainText("\\n".join(lines))
''')
replace_once(ui,
    '''        for group in result["duplicate_groups"]:
            rows.append(("Exact duplicates", fmt_bytes(group["recoverable_if_one_copy_removed"]),
                         group["paths"][0], f"{len(group['paths'])} identical copies; SHA-256 {group['sha256'][:16]}…"))
''',
    '''        for group in result["duplicate_groups"]:
            rows.append(("Exact duplicates", fmt_bytes(group["recoverable_if_one_copy_removed"]),
                         group["paths"][0], f"{len(group['paths'])} identical copies; SHA-256 {group['sha256'][:16]}…"))
        for item in result.get("downloads_review", []):
            rows.append(("Downloads review · " + item["kind"], fmt_bytes(item["size"]), item["path"],
                         f"{item['age_days']:.0f} days old · {item['reason']}"))
''')
replace_once(ui,
    '''            f"{len(result['large_files'])} large files · {len(result['duplicate_groups'])} duplicate groups"
            + (" · scan limit reached" if result["truncated"] else "")
''',
    '''            f"{len(result['large_files'])} large files · {len(result['duplicate_groups'])} duplicate groups · "
            f"{len(result.get('downloads_review', []))} Downloads items to review"
            + (" · Downloads review reached its 2,000-item display cap" if result.get("downloads_review_truncated") else "")
            + (" · scan limit reached" if result["truncated"] else "")
''')
replace_once(ui,
    '''                for group in result["duplicate_groups"]:
                    for duplicate_path in group["paths"]:
                        writer.writerow(["Exact duplicate", group["size"], duplicate_path, group["sha256"]])
''',
    '''                for group in result["duplicate_groups"]:
                    for duplicate_path in group["paths"]:
                        writer.writerow(["Exact duplicate", group["size"], duplicate_path, group["sha256"]])
                for item in result.get("downloads_review", []):
                    writer.writerow(["Downloads review · " + item["kind"], item["size"], item["path"],
                                     f"{item['age_days']:.0f} days old · {item['reason']}"])
''')
replace_once(ui,
    '''    def load_security(self): self.run_worker(defender_status,lambda x:self.security_info.setPlainText(f"Microsoft Defender status response:\\n{x[0]}\\n\\nCommand-line utility: {x[1] or 'Not found'}\\n\\nA missing status response does not prove that the computer is infected or unprotected."))\n''',
    '''    def load_security(self): self.run_worker(defender_status, self._show_defender_status)

    def _show_defender_status(self, result):
        raw, utility = result
        lines = ["MICROSOFT DEFENDER STATUS", "", raw or "Status unavailable",
                 "", f"Command-line utility: {utility or 'Not found'}"]
        try:
            data = json.loads(raw)
            pua = data.get("PUAProtection")
            pua_labels = {0: "Off", 1: "Enabled", 2: "Audit only", "0": "Off", "1": "Enabled", "2": "Audit only"}
            lines += ["", "Potentially unwanted app (PUA) blocking: " + pua_labels.get(pua, f"Unknown value ({pua})"),
                      "Real-time protection: " + ("Disabled" if data.get("DisableRealtimeMonitoring") else "Enabled / policy-managed")]
        except (TypeError, ValueError):
            lines += ["", "PUA protection status could not be interpreted from this response."]
        lines += ["", "A clean Defender status does not prove that every file is harmless. Use a full or custom scan for suspicious downloads."]
        self.security_info.setPlainText("\\n".join(lines))
''')
replace_once(ui,
    '''    def choose_defender_target(self):
''',
    '''    def scan_downloads_with_defender(self):
        target = Path.home() / "Downloads"
        if not target.is_dir():
            QMessageBox.warning(self, "Downloads folder unavailable", f"No Downloads folder was found at:\\n{target}")
            return
        if QMessageBox.question(
            self, "Scan Downloads with Microsoft Defender",
            f"Scan the entire Downloads folder?\\n\\n{target}\\n\\nDefender will handle any detections and quarantine actions. A torrent file or installer is not automatically malware; this scan checks their contents using Defender.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes
        ) != QMessageBox.Yes:
            return
        self.security_info.setPlainText("Submitting the Downloads folder to Microsoft Defender. Scan progress and final detections are reported by Windows Security.")
        def finished(result):
            self.security_info.setPlainText(result.get("message", "Defender returned no detailed scan status."))
            if result.get("details"):
                self.security_info.append("\\n\\nRecent Defender detection history (not attributed to this scan):\\n" + result["details"])
            if result.get("started"):
                QMessageBox.information(self, "Defender scan started", result["message"])
            else:
                QMessageBox.warning(self, "Defender scan could not start", result.get("message", "Unknown error"))
        self.run_worker(lambda: run_defender_custom_scan(str(target)), finished)

    def choose_defender_target(self):
''')

# Add GUI regression coverage for the new button and page.
gui_tests = source / "tests/test_gui_smoke.py"
replace_once(gui_tests,
    "    def test_page_switching_does_not_rebuild_or_lose_pages(self):\n",
    '''    def test_verified_cleanup_is_not_enabled_before_a_complete_scan(self):
        self.assertTrue(hasattr(self.window, "clean_verified_btn"))
        self.assertFalse(self.window.clean_verified_btn.isEnabled())
        self.assertIn("gamefocus", self.window.pages)

    def test_page_switching_does_not_rebuild_or_lose_pages(self):
''')

# Version/release metadata.
for relpath in ("VERSION", "installer.iss", "scripts/windows_release_smoke.ps1"):
    path = source / relpath
    data = path.read_text(encoding="utf-8")
    if "0.10.0" not in data:
        raise SystemExit(f"Expected v0.10.0 marker missing from {relpath}")
    path.write_text(data.replace("0.10.0", "0.11.0"), encoding="utf-8")
(source / "VERSION").write_text("0.11.0\n", encoding="utf-8")
(source / "RELEASE_NOTES_v0.11.0.md").write_text(
    "# PC Guardian v0.11.0\n\n"
    "## Automatic cleanup\n"
    "- Adds a one-click action for a narrow, high-confidence subset: old temporary .tmp/.temp files and old Windows thumbnail databases.\n"
    "- Requires a complete, non-truncated scan with no file/directory errors or process-inspection failure.\n"
    "- Revalidates the strict automatic-clean rule at deletion time and moves files to the Recycle Bin.\n"
    "- Browser/application caches, GPU shader caches, logs, downloads, installers and unknown files are not included.\n\n"
    "## Downloads and security\n"
    "- Adds read-only triage for old installers, archives, torrent metadata, partial downloads and large old Downloads items.\n"
    "- Adds a one-click Microsoft Defender scan request for the Downloads folder.\n"
    "- Defender status now includes PUA protection and real-time protection policy fields where available.\n\n"
    "## Software and startup inventory\n"
    "- Flags possible multiple registered versions of the same application for review; shared runtimes and drivers are excluded.\n"
    "- Expands read-only startup inventory to RunOnce, Explorer policy Run, Winlogon, AppInit/Load and Session Manager boot values.\n"
    "- No program is silently uninstalled and no startup entry is automatically disabled.\n",
    encoding="utf-8"
)
readme = source / "README.md"
readme_text = readme.read_text(encoding="utf-8")
readme_text += (
    "\n## Additional maintenance tools (v0.11.0)\n"
    "- Strict one-click automatic cleanup is limited to old temporary .tmp/.temp files and old Windows thumbnail databases; it requires a complete scan and revalidates before Recycle Bin operations.\n"
    "- Downloads analysis flags old installers, archives, torrent metadata, partial downloads and large old files for review; it never deletes Downloads automatically.\n"
    "- Security status includes Defender PUA settings where available, with a direct Defender scan request for Downloads.\n"
    "- Installed-software inventory flags possible multiple versions for review, and startup inspection covers additional registry autorun locations.\n"
)
readme.write_text(readme_text, encoding="utf-8")
print("Applied PC Guardian v0.11.0 cleanup, Downloads, Defender, software and startup improvements.")
