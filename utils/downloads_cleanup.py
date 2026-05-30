#!/usr/bin/env python3
"""Clean up Downloads folder - remove duplicates and unused installers."""
import os, shutil
from pathlib import Path

dl = Path.home() / "Downloads"
total = 0

def sizeof_fmt(num):
    for unit in ('B','KB','MB','GB','TB'):
        if abs(num) < 1024:
            return f"{num:.1f} {unit}"
        num /= 1024
    return f"{num:.1f} TB"

def rm(f):
    global total
    try:
        if f.is_file():
            sz = f.stat().st_size
            f.unlink()
            total += sz
            return sz
        elif f.is_dir():
            sz = sum(d.stat().st_size for d in f.rglob('*') if d.is_file())
            shutil.rmtree(str(f))
            total += sz
            return sz
    except (PermissionError, OSError) as e:
        print(f"  SKIP {f.name}: {e}")
    return 0

print("=== Downloads Cleanup ===")

# 1. Duplicate Docker installer (Docker already installed)
docker_inst = dl / "Docker Desktop Installer.exe"
if docker_inst.exists():
    sz = rm(docker_inst)
    print(f"  Docker Desktop Installer.exe: {sizeof_fmt(sz)}")

# 2. AnythingLLM installer
anything = dl / "AnythingLLMDesktop.exe"
if anything.exists():
    sz = rm(anything)
    print(f"  AnythingLLMDesktop.exe: {sizeof_fmt(sz)}")

# 3. Antigravity IDE installer
anti = dl / "Antigravity IDE.exe"
if anti.exists():
    sz = rm(anti)
    print(f"  Antigravity IDE.exe: {sizeof_fmt(sz)}")

# 4. llama-cuda.zip (already extracted)
llama_zip = dl / "llama-cuda.zip"
if llama_zip.exists():
    sz = rm(llama_zip)
    print(f"  llama-cuda.zip: {sizeof_fmt(sz)}")

# 5. kokoro-en tar.bz2 (already extracted)
kokoro = dl / "kokoro-en-v0_19.tar.bz2"
if kokoro.exists():
    sz = rm(kokoro)
    print(f"  kokoro-en-v0_19.tar.bz2: {sizeof_fmt(sz)}")

# 6. kokoro extracted dir
kokoro_dir = dl / "kokoro-en-v0_19"
if kokoro_dir.exists():
    sz = rm(kokoro_dir)
    print(f"  kokoro-en-v0_19/ (extracted): {sizeof_fmt(sz)}")

# 7. GGUF models in Downloads (duplicates of Ollama models)
gguf_dir = dl / "llama-bin-win-cpu-x64"
if gguf_dir.exists():
    sz = rm(gguf_dir)
    print(f"  llama-bin-win-cpu-x64/ (GGUF models): {sizeof_fmt(sz)}")

# 8. llama-cuda extracted folder
cuda_dir = dl / "llama-cuda"
if cuda_dir.exists():
    sz = rm(cuda_dir)
    print(f"  llama-cuda/ (extracted): {sizeof_fmt(sz)}")

print(f"\nTotal from Downloads: {sizeof_fmt(total)}")
