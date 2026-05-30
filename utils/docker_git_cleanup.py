#!/usr/bin/env python3
"""Clean up Docker images and prune git repos."""
import os, shutil, subprocess
from pathlib import Path

home = Path.home()
total = 0

def sizeof_fmt(num):
    for unit in ('B','KB','MB','GB','TB'):
        if abs(num) < 1024:
            return f"{num:.1f} {unit}"
        num /= 1024
    return f"{num:.1f} TB"

# 1. Docker data directories (engine not running, delete directly)
docker_dirs = [
    home / "AppData/Local/Docker",
    Path("C:/ProgramData/DockerDesktop"),
]
for d in docker_dirs:
    if d.exists():
        sz = sum(f.stat().st_size for f in d.rglob('*') if f.is_file()) / (1024**3)
        print(f"Removing {d.name}... ({sz:.1f} GB)")
        try:
            shutil.rmtree(str(d))
            total += sz
        except Exception as e:
            print(f"  SKIP: {e}")

# 2. Heavy .git objects - find git repos with large .git dirs
print("\n=== Large .git directories ===")
git_dirs = []
for root, dirs, files in os.walk(home):
    if '.git' in dirs and root.count(os.sep) - str(home).count(os.sep) <= 3:
        git_path = os.path.join(root, '.git')
        sz = sum(f.stat().st_size for f in Path(git_path).rglob('*') if f.is_file()) / (1024**3)
        if sz > 0.2:
            git_dirs.append((sz, root, git_path))

for sz, root, _ in sorted(git_dirs, reverse=True):
    print(f"  {root.replace(str(home), '~'):<40} {sz:.2f} GB")
    # Run git gc
    try:
        r = subprocess.run(
            ['git', 'gc', '--aggressive', '--prune=now'],
            cwd=root, capture_output=True, text=True, timeout=120)
        if r.returncode == 0:
            new_sz = sum(f.stat().st_size for f in Path(os.path.join(root, '.git')).rglob('*') if f.is_file()) / (1024**3)
            saved = sz - new_sz
            total += saved
            print(f"    git gc done: {sz:.2f} GB -> {new_sz:.2f} GB (freed {saved:.2f} GB)")
        else:
            print(f"    git gc error: {r.stderr[:200]}")
    except Exception as e:
        print(f"    SKIP: {e}")

print(f"\n--- Total freed from Docker + git: {sizeof_fmt(total * (1024**3))} ---")
