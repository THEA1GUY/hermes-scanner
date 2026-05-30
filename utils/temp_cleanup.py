#!/usr/bin/env python3
"""Clean up temp files, app updater caches, and leftover installers."""
import os, shutil
from pathlib import Path

home = Path.home()

def rm(path):
    try:
        if path.is_file():
            sz = path.stat().st_size
            path.unlink()
            return sz
        elif path.is_dir():
            sz = sum(f.stat().st_size for f in path.rglob('*') if f.is_file())
            shutil.rmtree(str(path))
            return sz
    except (PermissionError, OSError, FileNotFoundError) as e:
        print(f"  SKIP {path.name}: {e}")
    return 0

total = 0

# 1. App updater cached installers
updater_dirs = [
    home / "AppData/Local/anythingllm-desktop-updater/installer.exe",
    home / "AppData/Local/highlight-updater/pending",
    home / "AppData/Local/highlight-updater/installer.exe",
    home / "AppData/Local/Temp/antigravity-stable-user-x64",
    home / "AppData/Local/Temp/antigravity-ide-download.exe",
    home / "AppData/Local/@mmx-agentelectron-updater/installer.exe",
]

print("=== App Updater Caches ===")
for p in updater_dirs:
    if os.path.exists(p):
        sz = rm(p)
        total += sz
        print(f"  Deleted {p.name}: {sz/(1024**3):.2f} GB")

# 2. Windows Temp files (skip things in use)
temp_dir = Path(os.environ.get('TEMP', 'C:/Windows/Temp'))
if temp_dir.exists():
    print(f"\n=== Temp Files ({temp_dir}) ===")
    count = 0
    for f in temp_dir.iterdir():
        if count > 100:  # limit to avoid hanging
            break
        try:
            sz = rm(f)
            total += sz
            count += 1
        except:
            pass

# 3. VS Code cached extensions
vsix_path = home / "AppData/Roaming/Code/CachedExtensionVSIXs/google.geminicodeassist-2.81.0"
if vsix_path.exists():
    print(f"\n=== VS Code Cached Extension ===")
    sz = rm(vsix_path)
    total += sz
    print(f"  Deleted {vsix_path.name}: {sz/(1024**3):.2f} GB")

print(f"\n--- Total freed: {total/(1024**3):.2f} GB ---")
