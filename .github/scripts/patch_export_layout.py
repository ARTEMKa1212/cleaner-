from pathlib import Path

p = Path("project/pg_review/PC_Guardian/ui/main_window.py")
text = p.read_text(encoding="utf-8")

# Keep export beside the other cleanup-review tools so it is visible without
# scrolling to the bottom of the review page.
button = '''                export_candidates=QPushButton("Export candidate audit (CSV)…"); export_candidates.clicked.connect(self.export_cleanup_audit); tools.addWidget(export_candidates)
'''
if button not in text:
    raise SystemExit("Cleanup audit export button is missing; refusing to build without it")

method = "    def export_cleanup_audit(self):"
if method not in text:
    raise SystemExit("Cleanup audit export handler is missing; refusing to build without it")

# Add a tooltip explaining the scope and privacy of the local export.
text = text.replace(
    button,
    '''                export_candidates=QPushButton("Export audit CSV…"); export_candidates.setToolTip("Export all retained cleanup candidates, full paths, sizes, categories and safety reasons to a local CSV. Nothing is uploaded."); export_candidates.clicked.connect(self.export_cleanup_audit); tools.addWidget(export_candidates)
''',
    1
)
p.write_text(text, encoding="utf-8")
print("Kept the audit export button in the visible cleanup-review tools row and verified its handler.")
