from pathlib import Path
p = Path("project/pg_review/PC_Guardian/ui/main_window.py")
text = p.read_text(encoding="utf-8")
old = '''                export_candidates=QPushButton("Export candidate audit (CSV)…"); export_candidates.clicked.connect(self.export_cleanup_audit); tools.addWidget(export_candidates)
'''
if old not in text:
    raise SystemExit("Export button was not found in the cleanup tools row")
text = text.replace(old, "", 1)
old = '''                bar=QHBoxLayout(); self.clean_summary=QLabel("Run a cleanup scan to discover candidates."); bar.addWidget(self.clean_summary,1); delete=QPushButton("Clean selected files"); delete.setObjectName("primary"); delete.clicked.connect(self.clean_selected); bar.addWidget(delete); v.addLayout(bar)
'''
new = '''                bar=QHBoxLayout(); self.clean_summary=QLabel("Run a cleanup scan to discover candidates."); bar.addWidget(self.clean_summary,1); delete=QPushButton("Clean selected files"); delete.setObjectName("primary"); delete.clicked.connect(self.clean_selected); bar.addWidget(delete); export_candidates=QPushButton("Export audit CSV…"); export_candidates.clicked.connect(self.export_cleanup_audit); bar.addWidget(export_candidates); v.addLayout(bar)
'''
if old not in text:
    raise SystemExit("Cleanup summary row was not found")
p.write_text(text.replace(old, new, 1), encoding="utf-8")
print("Moved CSV export into the cleanup summary row to reduce toolbar width.")
