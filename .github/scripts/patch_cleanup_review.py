from pathlib import Path
import ntpath

root = Path("project/pg_review/PC_Guardian")

def replace(path, old, new):
    target = root / path
    text = target.read_text(encoding="utf-8")
    if old not in text:
        raise SystemExit(f"Expected source block not found in {path}; refusing partial patch")
    target.write_text(text.replace(old, new, 1), encoding="utf-8")

# Cleanup classification: only known NVIDIA shader-cache extensions are reviewable.
replace("core/intelligence.py",
'''from pathlib import Path
import re
''',
'''from pathlib import Path
import re
import ntpath
''')
replace("core/intelligence.py",
'''    suffix = p.suffix.casefold()
    name = str(path).replace("\\\\", "/").rsplit("/", 1)[-1].casefold()
''',
'''    suffix = ntpath.splitext(str(path))[1].casefold()
    name = str(path).replace("\\\\", "/").rsplit("/", 1)[-1].casefold()
''')
replace("core/intelligence.py",
'''    is_thumbnail_cache = name.startswith("thumbcache_") and suffix == ".db"
''',
'''    normal_path = str(path).replace("\\\\", "/").casefold()
    while "//" in normal_path:
        normal_path = normal_path.replace("//", "/")
    is_nvidia_shader_cache = any(marker in normal_path for marker in (
        "/nvidia/dxcache/", "/nvidia/glcache/"))
    if is_nvidia_shader_cache and suffix not in {".bin", ".toc", ".cache"}:
        return {"risk": "Protected", "reason": "File is inside an NVIDIA shader-cache folder but has an unrecognised file type. PC Guardian will not offer it for cleanup without a verified cache-file format.", "selectable": False}
    is_thumbnail_cache = name.startswith("thumbcache_") and suffix == ".db"
''')
replace("core/intelligence.py",
'''    elif suffix in {".tmp", ".temp", ".log", ".dmp"}:
''',
'''    elif is_nvidia_shader_cache:
        risk = "Review"
        reason = "Recognised NVIDIA DirectX/OpenGL shader-cache file (.bin, .toc or .cache). The driver can rebuild it, but games may stutter briefly while shaders are regenerated. Verify the full path before selecting."
        selectable = True
    elif suffix in {".tmp", ".temp", ".log", ".dmp"}:
''')

# Enforce the NVIDIA file-type restriction again at deletion time.
replace("core/cleaner.py",
'''def _cleanup_type_is_blocked(path: Path) -> bool:
    """Hard safety gate for files that must never be treated as disposable cache.

    UI risk labels are advisory; this check is enforced again immediately before
    any cleanup action. Windows thumbnail databases are the sole .db exception.
    """
    name = path.name.casefold()
''',
'''def _cleanup_type_is_blocked(path: Path) -> bool:
    """Hard safety gate for files that must never be treated as disposable cache.

    UI risk labels are advisory; this check is enforced again immediately before
    any cleanup action. Unknown files in NVIDIA shader-cache folders remain protected.
    """
    normal = str(path).replace("\\\\", "/").casefold()
    while "//" in normal:
        normal = normal.replace("//", "/")
    if any(marker in normal for marker in ("/nvidia/dxcache/", "/nvidia/glcache/")):
        if ntpath.splitext(str(path))[1].casefold() not in {".bin", ".toc", ".cache"}:
            return True
    name = path.name.casefold()
''')

# Cleaner review UI: sorting, full-path detail, export, and responsive column widths.
replace("ui/main_window.py",
'''                defender_folder=QPushButton("Scan a folder with Microsoft Defender…"); defender_folder.clicked.connect(self.choose_defender_target); tools.addWidget(defender_folder)
                self.recycle_summary=QLabel("Recycle Bin: checking…"); tools.addWidget(self.recycle_summary,1)
''',
'''                defender_folder=QPushButton("Scan a folder with Microsoft Defender…"); defender_folder.clicked.connect(self.choose_defender_target); tools.addWidget(defender_folder)
                export_candidates=QPushButton("Export candidate audit (CSV)…"); export_candidates.clicked.connect(self.export_cleanup_audit); tools.addWidget(export_candidates)
                self.recycle_summary=QLabel("Recycle Bin: checking…"); tools.addWidget(self.recycle_summary,1)
''')
replace("ui/main_window.py",
'''                self.cleanup_search.textChanged.connect(self._cleanup_filter_changed)
                filterbar.addWidget(self.cleanup_search, 1)
                self.cleanup_filter_summary=QLabel("Filters do not change what the scan discovered.")
''',
'''                self.cleanup_search.textChanged.connect(self._cleanup_filter_changed)
                filterbar.addWidget(self.cleanup_search, 1)
                filterbar.addWidget(QLabel("Sort"))
                self.cleanup_sort = QComboBox()
                self.cleanup_sort.addItem("Largest first", "size_desc")
                self.cleanup_sort.addItem("Smallest first", "size_asc")
                self.cleanup_sort.addItem("Oldest first", "oldest")
                self.cleanup_sort.addItem("Newest first", "newest")
                self.cleanup_sort.addItem("Path A–Z", "path")
                self.cleanup_sort.currentIndexChanged.connect(self._cleanup_filter_changed)
                filterbar.addWidget(self.cleanup_sort)
                self.cleanup_filter_summary=QLabel("Filters do not change what the scan discovered.")
''')
replace("ui/main_window.py",
'''                table.setColumnCount(5); table.setHorizontalHeaderLabels(["Select","Category","Item","Size","Safety"]); table.setSelectionBehavior(QAbstractItemView.SelectRows)
                table.itemChanged.connect(self._update_cleanup_selection_count)
''',
'''                table.setColumnCount(5); table.setHorizontalHeaderLabels(["Select","Category","Full path","Size","Assessment"]); table.setSelectionBehavior(QAbstractItemView.SelectRows)
                table.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
                header = table.horizontalHeader()
                header.setSectionResizeMode(0, QHeaderView.Fixed); table.setColumnWidth(0, 58)
                header.setSectionResizeMode(1, QHeaderView.Fixed); table.setColumnWidth(1, 165)
                header.setSectionResizeMode(2, QHeaderView.Stretch)
                header.setSectionResizeMode(3, QHeaderView.Fixed); table.setColumnWidth(3, 92)
                header.setSectionResizeMode(4, QHeaderView.Fixed); table.setColumnWidth(4, 112)
                table.setSortingEnabled(False)
                table.itemDoubleClicked.connect(self.show_cleanup_candidate_details)
                table.itemChanged.connect(self._update_cleanup_selection_count)
''')
replace("ui/main_window.py",
'''        if query:
            rows = [row for row in rows if query in row.get("path", "").casefold()]
        return rows
''',
'''        if query:
            rows = [row for row in rows if query in row.get("path", "").casefold()]
        sort_mode = self.cleanup_sort.currentData() if hasattr(self, "cleanup_sort") else "size_desc"
        if sort_mode == "size_asc":
            rows = sorted(rows, key=lambda row: (row.get("size", 0), row.get("path", "").casefold()))
        elif sort_mode == "oldest":
            rows = sorted(rows, key=lambda row: (row.get("modified", 0), row.get("path", "").casefold()))
        elif sort_mode == "newest":
            rows = sorted(rows, key=lambda row: (-row.get("modified", 0), row.get("path", "").casefold()))
        elif sort_mode == "path":
            rows = sorted(rows, key=lambda row: row.get("path", "").casefold())
        else:
            rows = sorted(rows, key=lambda row: (-row.get("size", 0), row.get("path", "").casefold()))
        return rows
''')
replace("ui/main_window.py",
'''            t.setItem(i, 2, QTableWidgetItem(path))
            t.setItem(i, 3, QTableWidgetItem(fmt_bytes(x["size"])))
            select.setCheckState(Qt.Checked if path in self.cleanup_selected_paths else Qt.Unchecked)
            cell = QTableWidgetItem(assessment["risk"])
            cell.setToolTip(assessment["reason"])
''',
'''            path_cell = QTableWidgetItem(path)
            path_cell.setToolTip(path)
            t.setItem(i, 2, path_cell)
            size_cell = QTableWidgetItem(fmt_bytes(x["size"]))
            size_cell.setData(Qt.UserRole, int(x["size"]))
            size_cell.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            t.setItem(i, 3, size_cell)
            select.setCheckState(Qt.Checked if path in self.cleanup_selected_paths else Qt.Unchecked)
            cell = QTableWidgetItem(assessment["risk"])
            cell.setToolTip(assessment["reason"] + "\\n\\nDouble-click this row for full file details.")
''')
needle = '''    def _update_cleanup_selection_count(self, *_):'''
methods = '''    def show_cleanup_candidate_details(self, item):
        row_index = item.row()
        if row_index < 0 or row_index >= len(getattr(self, "cleanup_paths", [])):
            return
        path = self.cleanup_paths[row_index]
        record = next((entry for entry in self.cleanup_all_rows if entry.get("path") == path), None)
        if not record:
            return
        age = max(0.0, (time.time() - record.get("modified", time.time())) / 3600)
        assessment = classify_cleanup_file(path, record.get("size", 0), age)
        modified = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(record.get("modified", 0)))
        message = (f"Full path:\\n{path}\\n\\nCategory: {record.get('category', 'Unknown')}\\n"
                   f"Size: {fmt_bytes(record.get('size', 0))}\\nLast modified: {modified}\\n"
                   f"Age: {age / 24:.1f} days\\n\\nAssessment: {assessment['risk']}\\n"
                   f"Reason: {assessment['reason']}\\n\\nNo file has been changed.")
        QMessageBox.information(self, "Cleanup candidate details", message)

    def export_cleanup_audit(self):
        rows = getattr(self, "cleanup_all_rows", [])
        if not rows:
            QMessageBox.information(self, "No scan results", "Run a cleanup scan before exporting an audit.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export cleanup candidate audit", "PC_Guardian_Cleanup_Audit.csv", "CSV files (*.csv)")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as handle:
                writer = csv.writer(handle)
                writer.writerow(["Full path", "Category", "Size bytes", "Size", "Last modified (local)", "Age hours", "Assessment", "Selectable", "Reason"])
                now = time.time()
                for entry in rows:
                    modified = float(entry.get("modified", 0))
                    age = max(0.0, (now - modified) / 3600)
                    assessment = classify_cleanup_file(entry.get("path", ""), int(entry.get("size", 0)), age)
                    writer.writerow([entry.get("path", ""), entry.get("category", "Unknown"), int(entry.get("size", 0)), fmt_bytes(entry.get("size", 0)), time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(modified)), f"{age:.1f}", assessment["risk"], assessment["selectable"], assessment["reason"]])
            QMessageBox.information(self, "Audit exported", f"Exported {len(rows):,} retained candidates to:\\n{path}\\n\\nThe CSV contains local file paths and metadata. It is not uploaded or transmitted by PC Guardian.")
        except OSError as exc:
            QMessageBox.warning(self, "Export failed", f"Could not write the audit file:\\n{exc}")

'''
if needle not in (root / "ui/main_window.py").read_text(encoding="utf-8"):
    raise SystemExit("Cleanup UI insertion point missing")
text = (root / "ui/main_window.py").read_text(encoding="utf-8")
(root / "ui/main_window.py").write_text(text.replace(needle, methods + needle, 1), encoding="utf-8")

# Add regression tests for NVIDIA shader-cache classification and deletion gate.
tests = root / "tests/test_cleaner_safety.py"
test_text = tests.read_text(encoding="utf-8")
test_text += '''

class NvidiaShaderCacheSafetyTests(unittest.TestCase):
    def test_known_nvidia_shader_cache_file_is_reviewable(self):
        from core.intelligence import classify_cleanup_file
        result = classify_cleanup_file(r"C:\\Users\\Test\\AppData\\Local\\NVIDIA\\DXCache\\shader.bin", 1024, 72)
        self.assertTrue(result["selectable"])
        self.assertIn("NVIDIA", result["reason"])

    def test_unknown_nvidia_shader_cache_file_is_protected(self):
        from core.intelligence import classify_cleanup_file
        result = classify_cleanup_file(r"C:\\Users\\Test\\AppData\\Local\\NVIDIA\\DXCache\\important.dat", 1024, 72)
        self.assertFalse(result["selectable"])
        self.assertEqual(result["risk"], "Protected")

    def test_deletion_gate_blocks_unknown_nvidia_shader_file(self):
        from core.cleaner import _cleanup_type_is_blocked
        self.assertTrue(_cleanup_type_is_blocked(Path(r"C:\\Users\\Test\\AppData\\Local\\NVIDIA\\DXCache\\unknown.dat")))
        self.assertFalse(_cleanup_type_is_blocked(Path(r"C:\\Users\\Test\\AppData\\Local\\NVIDIA\\DXCache\\shader.bin")))
'''
tests.write_text(test_text, encoding="utf-8")

(root / "VERSION").write_text("0.9.45\\n", encoding="utf-8")
installer = root / "installer.iss"
installer.write_text(installer.read_text(encoding="utf-8").replace('AppVersion "0.9.43"', 'AppVersion "0.9.45"'), encoding="utf-8")
(root / "RELEASE_NOTES_v0.9.45.md").write_text(
    "# PC Guardian v0.9.45\\n\\n- Improved cleanup review table sizing and full-path inspection.\\n"
    "- Added sorting by size, age, and path.\\n"
    "- Added local CSV export of all retained candidate metadata and classification reasons.\\n"
    "- NVIDIA DXCache/GLCache now accept only known shader-cache extensions for review; unknown types are protected at classification and deletion time.\\n"
    "- No automatic selection or deletion was introduced.\\n"
    "- Exact candidate-by-candidate audit still requires the user's exported CSV.\\n",
    encoding="utf-8")
print("Applied PC Guardian v0.9.45 cleanup review and NVIDIA safety improvements.")
