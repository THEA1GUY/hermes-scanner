#!/usr/bin/env python3
"""Scan disk usage for common space-wasting areas."""
import os, subprocess
from pathlib import Path

home = Path.home()

def sizeof_fmt(num):
    for unit in ('B','KB','MB','GB','TB'):
        if abs(num) < 1024:
            return f"{num:.1f} {unit}"
        num /= 1024
    return f"{num:.1f} TB"

def get_size(path, max_depth=3, current_depth=0):
    total = 0
    try:
        with os.scandir(path) as it:
            for entry in it:
                try:
                    if entry.is_file(follow_symlinks=False):
                        total += entry.stat(follow_symlinks=False).st_size
                    elif entry.is_dir(follow_symlinks=False) and current_depth < max_depth:
                        total += get_size(entry.path, max_depth, current_depth + 1)
                except (PermissionError, OSError):
                    pass
    except (PermissionError, OSError, FileNotFoundError):
        pass
    return total

targets = [
    ("NVIDIA DXCache",     home / "AppData/Local/NVIDIA/DXCache"),
    ("AMD DxcCache",       home / "AppData/Local/AMD/DxcCache"),
    ("AMD GNCache",        home / "AppData/Local/AMD/GNCache"),
    ("Miniconda3 pkgs",    home / "miniconda3/pkgs"),
    ("Anaconda3 pkgs",     home / "anaconda3/pkgs"),
    ("Ollama blobs",       home / ".ollama/models/blobs"),
    ("Ollama blobs",       home / ".ollama/blobs"),
    ("Docker images",      home / "AppData/Local/Docker"),
    ("Downloads",          home / "Downloads"),
    ("Desktop",            home / "Desktop"),
    ("Documents",          home / "Documents"),
]

print(f"{'Item':<25} {'Size':>12}")
print("-" * 38)
for name, path in targets:
    if path.exists():
        size = get_size(path, max_depth=3)
        label = f"{name:<25}"
        if size > 0:
            print(f"{label} {sizeof_fmt(size):>12}")
        elif size == 0:
            print(f"{label} {'empty':>12}")

# Temp folder
temp_path = Path(os.environ.get('TEMP', 'C:/Windows/Temp'))
if temp_path.exists():
    sz = get_size(temp_path, max_depth=2)
    print(f"{'Windows Temp':<25} {sizeof_fmt(sz):>12}")

# Recycle Bin via PowerShell
r = subprocess.run(
    ['powershell', '-Command',
     '(Get-ChildItem -Path "C:\$Recycle.Bin" -Recurse -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum / 1GB'],
    capture_output=True, text=True, timeout=30)
rb_size = r.stdout.strip()
if rb_size:
    print(f"{'Recycle Bin':<25} {float(rb_size):>10.1f} GB")

# D: drive items
d_items = [
    ("D:/SteamLibrary/steamapps/common", Path("D:/SteamLibrary/steamapps/common")),
    ("D:/$WINDOWS.~TMP", Path("D:/$WINDOWS.~TMP")),
]
for name, path in d_items:
    if path.exists():
        sz = get_size(path, max_depth=2)
        if sz > 0:
            print(f"{name:<25} {sizeof_fmt(sz):>12}")

# D: Steam orphaned downloads
d_downloads = Path("D:/SteamLibrary/steamapps/downloading")
if d_downloads.exists():
    sz = get_size(d_downloads, max_depth=3)
    if sz > 0:
        print(f"{'D: Steam downloading/':<25} {sizeof_fmt(sz):>12}")
