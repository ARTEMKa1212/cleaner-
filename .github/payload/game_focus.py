"""Read-only gaming performance triage. Never terminates processes or changes settings."""
from __future__ import annotations
import os
import platform
import shutil
import subprocess
import time

import psutil

MAX_PROCESSES = 1500
MAX_DISPLAY = 30

PROTECTED_PROCESS_NAMES = {
    "system", "system idle process", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "winlogon.exe",
    "dwm.exe", "explorer.exe", "audiodg.exe", "fontdrvhost.exe",
    "securityhealthservice.exe", "msmpeng.exe", "nissrv.exe", "sense.exe",
    "searchindexer.exe", "memory compression",
}
SECURITY_PROCESS_NAMES = {
    "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe",
    "securityhealthsystray.exe", "mbamservice.exe", "avp.exe",
    "avgsvc.exe", "avguard.exe", "ekrn.exe",
}
OPTIONAL_APP_HINTS = {
    "spotify.exe": "Music application",
    "discord.exe": "Chat application",
    "slack.exe": "Chat application",
    "teams.exe": "Communication application",
    "ms-teams.exe": "Communication application",
    "zoom.exe": "Video meeting application",
    "dropbox.exe": "Cloud synchronisation application",
    "onedrive.exe": "Cloud synchronisation application",
    "googledrivefs.exe": "Cloud synchronisation application",
    "adobeipcbroker.exe": "Creative application helper",
}


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path)) if path else ""


def _inside(path: str, roots: list[str]) -> bool:
    candidate = _norm(path)
    if not candidate:
        return False
    for root in roots:
        base = _norm(root)
        try:
            if os.path.commonpath((candidate, base)) == base:
                return True
        except (ValueError, OSError):
            continue
    return False


def _windows_roots() -> list[str]:
    return [os.environ.get("WINDIR", r"C:\Windows")]


def classify_running_process(name: str, executable: str, game_roots=None) -> dict:
    """Classify by evidence; never equate high resource use with safe-to-close."""
    base = (name or "").casefold()
    roots = list(game_roots or [])
    if base in SECURITY_PROCESS_NAMES:
        return {"group": "Security software", "action": "Protected",
                "reason": "Security or antivirus component. Do not close during a game."}
    if base in PROTECTED_PROCESS_NAMES or _inside(executable, _windows_roots()):
        return {"group": "Windows / system", "action": "Protected",
                "reason": "Windows or system component. Do not terminate."}
    if _inside(executable, roots):
        return {"group": "Game process", "action": "Protected",
                "reason": "Executable is inside a discovered game library. Never treat game processes as background clutter."}
    hint = OPTIONAL_APP_HINTS.get(base)
    if hint:
        return {"group": hint, "action": "Review manually",
                "reason": "Potentially optional user application. Close it only if you recognise it and do not need it during gameplay."}
    return {"group": "Other / unknown", "action": "Do not change",
            "reason": "PC Guardian cannot establish that this process is unnecessary. Leave it running unless you identify it."}


def _gpu_snapshot() -> dict:
    """Optional NVIDIA telemetry; AMD/Intel and unsupported systems remain unavailable."""
    exe = shutil.which("nvidia-smi")
    if not exe:
        for candidate in (r"C:\Windows\System32\nvidia-smi.exe",
                          r"C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe"):
            if os.path.isfile(candidate):
                exe = candidate
                break
    if not exe:
        return {"available": False, "vendor": "Unknown / unsupported",
                "note": "GPU telemetry is unavailable through nvidia-smi on this system."}
    query = "utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw"
    try:
        p = subprocess.run([exe, f"--query-gpu={query}", "--format=csv,noheader,nounits"],
                           capture_output=True, text=True, timeout=4,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if p.returncode != 0 or not p.stdout.strip():
            return {"available": False, "vendor": "NVIDIA",
                    "note": (p.stderr or "nvidia-smi returned no data")[:300]}
        rows = []
        for line in p.stdout.splitlines()[:8]:
            cols = [x.strip() for x in line.split(",")]
            if len(cols) != 5:
                continue
            try:
                rows.append({"utilization_percent": float(cols[0]),
                             "memory_used_mb": float(cols[1]),
                             "memory_total_mb": float(cols[2]),
                             "temperature_c": float(cols[3]),
                             "power_w": float(cols[4]) if cols[4].casefold() not in {"n/a", "[n/a]"} else None})
            except ValueError:
                continue
        return {"available": bool(rows), "vendor": "NVIDIA", "devices": rows,
                "note": "Live NVIDIA telemetry; values are a point-in-time sample." if rows
                        else "NVIDIA returned an unrecognised telemetry format."}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "vendor": "NVIDIA", "note": str(exc)[:300]}


def collect_game_focus_snapshot(sample_seconds: float = 2.0, game_roots=None,
                                max_processes: int = MAX_PROCESSES) -> dict:
    """Sample processes twice and report resource pressure; never changes system state."""
    if platform.system() != "Windows":
        return {"available": False, "message": "Gaming focus diagnostics require Windows.",
                "processes": [], "games": [], "background": []}
    interval = max(1.0, min(float(sample_seconds), 8.0))
    if game_roots is None:
        try:
            from core.system_discovery import discover_game_libraries
            game_roots = [x["path"] for x in discover_game_libraries()]
        except Exception:
            game_roots = []
    roots = [str(x) for x in game_roots or []]
    processes, truncated = [], False
    try:
        iterator = psutil.process_iter(["pid", "name", "exe", "memory_info", "status", "username"])
        for proc in iterator:
            if len(processes) >= max(1, min(int(max_processes), MAX_PROCESSES)):
                truncated = True
                break
            try:
                proc.cpu_percent(None)
                processes.append(proc)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
    except (psutil.Error, OSError) as exc:
        return {"available": False, "message": f"Process inventory failed: {exc}",
                "processes": [], "games": [], "background": []}
    time.sleep(interval)
    rows = []
    for proc in processes:
        try:
            info = proc.as_dict(attrs=["pid", "name", "exe", "memory_info", "status", "username"])
            mem = info.get("memory_info")
            name = info.get("name") or "Unknown"
            exe = info.get("exe") or ""
            assessment = classify_running_process(name, exe, roots)
            rows.append({"pid": info.get("pid"), "name": name, "executable": exe,
                         "memory_bytes": int(mem.rss) if mem else 0,
                         "cpu_percent": float(proc.cpu_percent(None) or 0),
                         "status": info.get("status") or "", "username": info.get("username") or "",
                         **assessment})
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    games = [x for x in rows if x["group"] == "Game process"]
    background = [x for x in rows if x["group"] not in
                  {"Game process", "Windows / system", "Security software"}]
    top_cpu = sorted(rows, key=lambda x: x["cpu_percent"], reverse=True)[:MAX_DISPLAY]
    top_memory = sorted(rows, key=lambda x: x["memory_bytes"], reverse=True)[:MAX_DISPLAY]
    total_ram = psutil.virtual_memory()
    gpu = _gpu_snapshot()
    findings = []
    if not games:
        findings.append("No process inside a discovered game library was detected. Start the game first, or check that its library is discoverable.")
    if total_ram.percent >= 90:
        findings.append(f"System RAM usage is high ({total_ram.percent:.1f}%). Check the top memory consumers before changing anything.")
    elif total_ram.percent >= 80:
        findings.append(f"System RAM usage is elevated ({total_ram.percent:.1f}%). This may contribute to paging or stutter.")
    if any(x["cpu_percent"] >= 25 for x in background):
        heavy = sorted((x for x in background if x["cpu_percent"] >= 25),
                       key=lambda x: x["cpu_percent"], reverse=True)[:5]
        findings.append("Background CPU activity detected: " +
                        ", ".join(f"{x['name']} ({x['cpu_percent']:.1f}%)" for x in heavy) +
                        ". Verify each process before closing it.")
    if not findings:
        findings.append("No obvious high-RAM or high-CPU background process was detected in this sample. This does not rule out GPU, thermal, driver or network bottlenecks.")
    return {"available": True, "message": "Read-only gaming performance sample completed.",
            "sample_seconds": interval, "processes_sampled": len(rows), "truncated": truncated,
            "game_roots": roots, "games": games, "background": background,
            "top_cpu": top_cpu, "top_memory": top_memory,
            "ram": {"total": total_ram.total, "available": total_ram.available, "percent": total_ram.percent},
            "gpu": gpu, "findings": findings,
            "safety": "No process was terminated and no Windows, startup, power or game setting was changed."}
