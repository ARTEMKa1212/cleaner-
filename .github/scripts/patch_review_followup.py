from pathlib import Path
p = Path("project/pg_review/PC_Guardian/ui/main_window.py")
text = p.read_text(encoding="utf-8")
pairs = [
('''                self.cleanup_sort.addItem("Path A–Z", "path")
''',
 '''                self.cleanup_sort.addItem("Path A–Z", "path")
                self.cleanup_sort.addItem("Category A–Z", "category")
'''),
('''        elif sort_mode == "path":
            rows = sorted(rows, key=lambda row: row.get("path", "").casefold())
        else:
''',
 '''        elif sort_mode == "path":
            rows = sorted(rows, key=lambda row: row.get("path", "").casefold())
        elif sort_mode == "category":
            rows = sorted(rows, key=lambda row: (row.get("category", "").casefold(), -row.get("size", 0)))
        else:
'''),
('''            f"{len(getattr(self, 'cleanup_all_rows', [])):,} reviewable · "''',
 '''            f"{self.cleanup_meta.get('reviewable_candidates', len(getattr(self, 'cleanup_all_rows', []))):,} reviewable · "''')
]
for old, new in pairs:
    if old not in text:
        raise SystemExit("Cleanup review follow-up patch could not find an expected UI block")
    text = text.replace(old, new, 1)
p.write_text(text, encoding="utf-8")
print("Added category sorting and corrected the reviewable-item count.")
