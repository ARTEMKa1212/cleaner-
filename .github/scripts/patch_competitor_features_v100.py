from __future__ import annotations
import os
import shutil
from pathlib import Path

repo = Path(__file__).resolve().parents[2]
source = Path(os.environ["PCG_SOURCE"])
if not (source / "requirements.txt").is_file():
    raise SystemExit(f"PC Guardian source not found: {source}")

shutil.copy2(repo / ".github/payload/game_focus.py", source / "core/game_focus.py")
shutil.copy2(repo / ".github/payload/test_game_focus.py", source / "tests/test_game_focus.py")


def replace_once(path: Path, old: str, new: str):
    text = path.read_text(encoding="utf-8")
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"Expected exactly one patch target in {path}: found {count}: {old[:100]!r}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


ui = source / "ui/main_window.py"
replace_once(ui,
    "from core.performance import collect_performance_snapshot",
    "from core.performance import collect_performance_snapshot\nfrom core.game_focus import collect_game_focus_snapshot")
replace_once(ui,
    'advanced_pages=[("hardware","Hardware health"),("performance","Performance"),("maintenance","Updates & recovery"),("processes","Processes"),("startup","Startup"),("software","Installed software"),("security","Security"),("storage","Storage analysis"),("diagnostics","Windows diagnostics"),("services","Windows services"),("tasks","Scheduled tasks"),("history","Scan history")]',
    'advanced_pages=[("hardware","Hardware health"),("performance","Performance"),("gamefocus","Gaming focus"),("maintenance","Updates & recovery"),("processes","Processes"),("startup","Startup"),("software","Installed software"),("security","Security"),("storage","Storage analysis"),("diagnostics","Windows diagnostics"),("services","Windows services"),("tasks","Scheduled tasks"),("history","Scan history")]')
performance_line = "        self.performance_table=QTableWidget(0,5); self.performance_table.setHorizontalHeaderLabels([\"PID\",\"Process\",\"Memory\",\"CPU %\",\"Status\"]); self.performance_table.setAlternatingRowColors(True); self.performance_table.setEditTriggers(QAbstractItemView.NoEditTriggers); self.performance_table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive); self.performance_table.horizontalHeader().setStretchLastSection(True); self.performance_table.setWordWrap(False); self.performance_table.verticalHeader().setVisible(False); self.performance_table.setShowGrid(False); pv.addWidget(self.performance_table,1)"
replace_once(ui, performance_line + chr(10),
    """        self.performance_table=QTableWidget(0,5); self.performance_table.setHorizontalHeaderLabels(["PID","Process","Memory","CPU %","Status"]); self.performance_table.setAlternatingRowColors(True); self.performance_table.setEditTriggers(QAbstractItemView.NoEditTriggers); self.performance_table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive); self.performance_table.horizontalHeader().setStretchLastSection(True); self.performance_table.setWordWrap(False); self.performance_table.verticalHeader().setVisible(False); self.performance_table.setShowGrid(False); pv.addWidget(self.performance_table,1)
        gv=self.page("gamefocus","Gaming focus","Measure game and background process activity while a game is running. Diagnostic-only: no processes are killed or settings changed.")
        self.gamefocus_info=QTextEdit(); self.gamefocus_info.setReadOnly(True); self.gamefocus_info.setMaximumHeight(220); gv.addWidget(self.gamefocus_info)
        gamebar=QHBoxLayout()
        analyse=QPushButton("Analyse while a game is running"); analyse.setObjectName("primary"); analyse.clicked.connect(self.load_game_focus); gamebar.addWidget(analyse)
        gv.addLayout(gamebar)
        self.gamefocus_table=QTableWidget(0,7); self.gamefocus_table.setHorizontalHeaderLabels(["PID","Process","CPU %","Memory","Classification","Action","Executable"]); self.gamefocus_table.setAlternatingRowColors(True); self.gamefocus_table.setEditTriggers(QAbstractItemView.NoEditTriggers); self.gamefocus_table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive); self.gamefocus_table.horizontalHeader().setStretchLastSection(True); self.gamefocus_table.setWordWrap(False); self.gamefocus_table.verticalHeader().setVisible(False); self.gamefocus_table.setShowGrid(False); gv.addWidget(self.gamefocus_table,1)
""")
replace_once(ui,
    '        elif key=="performance": self.load_performance()\n',
    '        elif key=="performance": self.load_performance()\n        elif key=="gamefocus": self.load_game_focus()\n')
replace_once(ui,
    '    def load_hardware(self):\n',
    '''    def load_game_focus(self):
        self.gamefocus_info.setPlainText(
            "Sampling running processes for 3 seconds. Start the game before analysing for the most useful result. "
            "Unknown processes are never labelled safe to close; Windows and security processes are protected."
        )
        self.run_worker(lambda: collect_game_focus_snapshot(sample_seconds=3.0), self._show_game_focus)

    def _show_game_focus(self, report):
        if not report.get("available"):
            self.gamefocus_info.setPlainText(report.get("message", "Gaming diagnostics unavailable."))
            self._table(self.gamefocus_table, [])
            return
        lines = [
            "GAMING PERFORMANCE SAMPLE",
            f"Processes sampled: {report.get('processes_sampled', 0):,}" +
                (" · process inventory reached its safety limit" if report.get("truncated") else ""),
            f"Game processes detected: {len(report.get('games', []))}",
            f"System RAM: {report.get('ram', {}).get('percent', 0):.1f}% used · "
                f"{fmt_bytes(report.get('ram', {}).get('available', 0))} available",
            "",
            "ASSESSMENT",
            *[f"• {finding}" for finding in report.get("findings", [])],
            "",
            "GPU TELEMETRY",
        ]
        gpu = report.get("gpu", {})
        if gpu.get("available"):
            for index, device in enumerate(gpu.get("devices", []), 1):
                lines.append(
                    f"NVIDIA GPU {index}: {device['utilization_percent']:.1f}% load · "
                    f"{device['memory_used_mb']:.0f}/{device['memory_total_mb']:.0f} MB VRAM · "
                    f"{device['temperature_c']:.0f}°C"
                )
        else:
            lines.append(gpu.get("note", "GPU telemetry unavailable."))
        lines += ["", report.get("safety", "No system changes were made.")]
        combined = {}
        for item in report.get("top_cpu", []):
            combined[item["pid"]] = dict(item)
        for item in report.get("top_memory", []):
            if item["pid"] not in combined:
                combined[item["pid"]] = dict(item)
        rows = sorted(combined.values(), key=lambda x: (x["group"] != "Game process", -x["cpu_percent"]))[:30]
        self._table(self.gamefocus_table, [
            (item.get("pid", ""), item["name"], f"{item['cpu_percent']:.1f}",
             fmt_bytes(item["memory_bytes"]), item["group"], item["action"], item["executable"])
            for item in rows
        ])
        self.gamefocus_info.setPlainText("\\n".join(lines))
        self.statusBar().showMessage("Gaming focus analysis complete — diagnostic only; no processes or settings changed")

    def load_hardware(self):
''')
# Release metadata is synchronised only after the existing v0.9.53 patches have run.
for relpath, old, new in [
    ("VERSION", "0.9.53", "0.10.0"),
    ("installer.iss", "0.9.53", "0.10.0"),
    ("scripts/windows_release_smoke.ps1", "0.9.53", "0.10.0"),
]:
    path = source / relpath
    data = path.read_text(encoding="utf-8")
    if old not in data:
        raise SystemExit(f"Expected release marker {old} missing from {relpath}")
    path.write_text(data.replace(old, new), encoding="utf-8")
(source / "VERSION").write_text("0.10.0\n", encoding="utf-8")
(source / "RELEASE_NOTES_v0.10.0.md").write_text(
    "# PC Guardian v0.10.0\n\n"
    "## Gaming focus diagnostics\n"
    "- Adds a read-only gaming performance sample that identifies game processes in discovered game libraries.\n"
    "- Samples CPU and RAM use for running processes and reports likely background CPU pressure.\n"
    "- Adds optional NVIDIA GPU utilisation, VRAM, temperature and power telemetry through nvidia-smi.\n"
    "- Protects Windows, game and security processes in classification; known user applications are review-only and unknown processes are not marked safe to close.\n"
    "- Does not terminate processes, change power plans, modify startup entries or alter game settings.\n\n"
    "## Scope and limitations\n"
    "- GPU telemetry is currently NVIDIA-only where nvidia-smi is available. AMD/Intel GPU, per-core thermal, frame-time and network-latency telemetry are not yet included.\n"
    "- The sample is diagnostic and cannot guarantee a game will reach maximum performance. Run it while the game is active.\n",
    encoding="utf-8"
)
readme = source / "README.md"
readme_text = readme.read_text(encoding="utf-8")
readme_text += (
    "\n## Gaming focus diagnostics (v0.10.0)\n"
    "- Read-only process sampling while a game is running, game-library process identification, CPU/RAM pressure analysis and optional NVIDIA GPU telemetry.\n"
    "- No automatic process termination or changes to Windows power, startup, security or game settings. Unknown processes remain non-actionable.\n"
)
readme.write_text(readme_text, encoding="utf-8")
print("Applied v0.10.0 gaming focus diagnostics.")
