#!/usr/bin/env python3
"""Find files >100MB on C: drive user profile (depth limit to avoid hangs)."""
import os
from pathlib import Path

home = Path.home()

def sizeof_fmt(num):
    for unit in ('B','KB','MB','GB','TB'):
        if abs(num) < 1024:
            return f"{num:.1f} {unit}"
        num /= 1024
    return f"{num:.1f} TB"

big_files = []
skip_dirs = {
    'AppData/Local/NVIDIA', 'AppData/Local/AMD', 'AppData/Local/Docker',
    'AppData/Local/Microsoft', 'AppData/Local/Programs',
    'AppData/Roaming/Microsoft', 'AppData/Roaming/uv',
    '.ollama', 'miniconda3', 'anaconda3',
}

for root, dirs, files in os.walk(home):
    # Skip system/deep known dirs
    rel = os.path.relpath(root, home)
    if any(rel.startswith(s) for s in skip_dirs):
        dirs.clear()
        continue
    # Depth limit
    if rel.count(os.sep) >= 4:
        dirs.clear()
        continue
    for f in files:
        try:
            fp = os.path.join(root, f)
            sz = os.path.getsize(fp)
            if sz > 100 * 1024 * 1024:
                big_files.append((sz, fp))
        except:
            pass

print(f"{'Size':>10}  Path")
print("-" * 80)
for sz, fp in sorted(big_files, reverse=True)[:30]:
    print(f"{sizeof_fmt(sz):>10}  {fp}")
