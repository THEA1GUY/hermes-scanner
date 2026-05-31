#!/usr/bin/env python3
"""
Downloads Security Scanner
Monitors Downloads folder for new files, analyzes them with DeepSeek via OpenRouter,
and provides safety reports with Windows toast notifications.
Designed to run as a cron job (no_agent=True mode).
"""

import os
import sys
import json
import hashlib
import subprocess
import tempfile
import re
import zipfile
import tarfile
import xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime, timezone

try:
    import requests
except ImportError:
    requests = None

# ── Config ──────────────────────────────────────────────────────────
DOWNLOADS_DIR = os.path.expanduser("~/Downloads")
STATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".downloads_scanner")
STATE_FILE = os.path.join(STATE_DIR, "known_files.json")
REPORT_DIR = os.path.join(STATE_DIR, "reports")
os.makedirs(STATE_DIR, exist_ok=True)
os.makedirs(REPORT_DIR, exist_ok=True)

DEEPSEEK_API_KEY = os.environ.get("DEEPSEEK_API_KEY")
DEEPSEEK_MODEL   = os.environ.get("SCANNER_MODEL", "deepseek-chat")
DEEPSEEK_URL     = "https://api.deepseek.com/v1/chat/completions"

# Fallbacks
OPENROUTER_API_KEY = os.environ.get("OPENROUTER_API_KEY")
OPENROUTER_MODEL   = "deepseek/deepseek-v4-pro"
OPENROUTER_URL     = "https://openrouter.ai/api/v1/chat/completions"

GROQ_API_KEY = os.environ.get("GROQ_API_KEY")
GROQ_MODEL   = os.environ.get("SCANNER_GROQ_MODEL", "llama-3.3-70b-versatile")
GROQ_URL     = "https://api.groq.com/openai/v1/chat/completions"

VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY")
VT_URL = "https://www.virustotal.com/api/v3/files/{}"

# Notification sound by risk level
RISK_SOUNDS = {
    "safe":      "SystemAsterisk",
    "suspicious": "SystemExclamation",
    "dangerous": "SystemHand",
    "unknown":   "SystemDefault",
}

# Text/code file extensions we can read and analyze
TEXT_EXTENSIONS = {
    '.py', '.js', '.ts', '.jsx', '.tsx', '.html', '.htm', '.css', '.scss',
    '.json', '.xml', '.yaml', '.yml', '.toml', '.ini', '.cfg', '.conf',
    '.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd', '.rb', '.go', '.rs',
    '.java', '.c', '.cpp', '.h', '.hpp', '.cs', '.swift', '.kt', '.scala',
    '.php', '.pl', '.pm', '.lua', '.r', '.m', '.mm', '.sql', '.tex',
    '.txt', '.md', '.rst', '.log', '.csv', '.tsv', '.env', '.gitignore',
    '.dockerfile', '.gradle', '.sln', '.csproj', '.vue', '.svelte',
    '.makefile', 'makefile', 'cmakelists.txt', 'dockerfile',
    '.cfg', '.reg', '.inf', '.psm1', '.psd1', '.asc', '.sig',
    '.terraform', '.tf', '.hcl', '.proto', '.graphql', '.gql',
}

ARCHIVE_EXTENSIONS = {'.zip', '.tar', '.gz', '.tgz', '.tar.gz', '.tar.bz2', '.tar.xz'}

EXECUTABLE_EXTENSIONS = {'.exe', '.msi', '.dll', '.so', '.bin', '.elf', '.appimage',
                         '.deb', '.rpm', '.msu', '.ps1', '.vbs', '.jar'}

MAX_TEXT_SIZE = 512 * 1024
MAX_ARCHIVE_LIST = 200
MAX_STRINGS_LENGTH = 10000

# ── Helpers ─────────────────────────────────────────────────────────

def load_state():
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, 'r') as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            pass
    return {"files": {}}


def save_state(state):
    with open(STATE_FILE, 'w') as f:
        json.dump(state, f, indent=2)


def get_file_signature(path):
    try:
        st = os.stat(path)
        return f"{st.st_mtime}:{st.st_size}"
    except OSError:
        return None


def get_new_files(state):
    new_files = []
    known = state.get("files", {})
    try:
        for entry in os.scandir(DOWNLOADS_DIR):
            if entry.is_dir():
                continue
            sig = get_file_signature(entry.path)
            if sig is None:
                continue
            if known.get(entry.path) != sig:
                new_files.append(entry.path)
    except OSError as e:
        print(f"ERROR: Could not scan Downloads: {e}", file=sys.stderr)
        return []
    return new_files


def update_state(state, analyzed_paths):
    for path in analyzed_paths:
        sig = get_file_signature(path)
        if sig:
            state["files"][path] = sig
    save_state(state)


def is_text_file(path):
    ext = Path(path).suffix.lower()
    name = Path(path).name.lower()
    if ext in TEXT_EXTENSIONS or name in ('makefile', 'cmakelists.txt', 'dockerfile'):
        return True
    try:
        with open(path, 'rb') as f:
            chunk = f.read(1024)
        return b'\x00' not in chunk
    except:
        return False


def read_file_content(path):
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            content = f.read(MAX_TEXT_SIZE)
        if len(content) >= MAX_TEXT_SIZE:
            content += "\n\n[... file truncated, showing first 512 KB ...]"
        return content
    except Exception as e:
        return f"[Could not read: {e}]"


def get_file_metadata(path):
    try:
        st = os.stat(path)
        size_gb = st.st_size / (1024**3)
        size_mb = st.st_size / (1024**2)
        size_kb = st.st_size / 1024
        if size_gb >= 1:
            size_str = f"{size_gb:.2f} GB"
        elif size_mb >= 1:
            size_str = f"{size_mb:.1f} MB"
        else:
            size_str = f"{size_kb:.0f} KB"
        mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        return {
            "size": st.st_size,
            "size_str": size_str,
            "modified": mtime,
            "created": datetime.fromtimestamp(st.st_ctime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        }
    except OSError as e:
        return {"error": str(e)}


def get_file_hash(path):
    h = hashlib.sha256()
    try:
        with open(path, 'rb') as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except:
        return "[hash failed]"


def check_virustotal(sha256):
    """Check SHA-256 hash against VirusTotal. Returns dict or None."""
    if not VIRUSTOTAL_API_KEY or not requests:
        return None
    if sha256 == "[hash failed]":
        return None
    try:
        resp = requests.get(
            VT_URL.format(sha256),
            headers={"x-apikey": VIRUSTOTAL_API_KEY},
            timeout=15,
        )
        if resp.status_code == 404:
            return {"found": False, "message": "Not in VirusTotal database (new/rare file)"}
        if resp.status_code == 200:
            data = resp.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            total = sum(stats.values())
            name = data.get("data", {}).get("attributes", {}).get("meaningful_name", "")
            return {
                "found": True,
                "malicious": malicious,
                "suspicious": suspicious,
                "total_engines": total,
                "name": name,
                "summary": f"{malicious}/{total} engines flagged as malicious",
            }
        return {"found": False, "message": f"VT returned HTTP {resp.status_code}"}
    except Exception as e:
        return {"found": False, "message": f"VT lookup failed: {e}"}


def list_archive_contents(path):
    try:
        ext = Path(path).suffix.lower()
        if ext == '.zip' or path.lower().endswith('.zip'):
            with zipfile.ZipFile(path, 'r') as z:
                return z.namelist()[:MAX_ARCHIVE_LIST]
        elif ext in ('.tar', '.gz', '.bz2', '.xz') or any(path.lower().endswith(e) for e in ('.tar.gz', '.tgz', '.tar.bz2', '.tar.xz')):
            mode = 'r:gz' if path.lower().endswith(('.tar.gz', '.tgz')) else \
                   'r:bz2' if path.lower().endswith('.tar.bz2') else \
                   'r:xz' if path.lower().endswith('.tar.xz') else 'r:'
            with tarfile.open(path, mode) as t:
                return [m.name for m in t.getmembers()[:MAX_ARCHIVE_LIST]]
        return ["[Could not parse archive format]"]
    except Exception as e:
        return [f"[Archive read error: {e}]"]


def extract_office_text(path):
    """Extract readable text from .docx/.xlsx/.pptx (all are zip+XML containers)."""
    ext = Path(path).suffix.lower()
    texts = []
    try:
        with zipfile.ZipFile(path, 'r') as z:
            names = set(z.namelist())
            if ext == '.docx':
                targets = ['word/document.xml']
            elif ext == '.xlsx':
                targets = (['xl/sharedStrings.xml'] if 'xl/sharedStrings.xml' in names else []) + \
                          sorted(n for n in names if n.startswith('xl/worksheets/') and n.endswith('.xml'))[:5]
            elif ext == '.pptx':
                targets = sorted(n for n in names if re.match(r'ppt/slides/slide\d+\.xml', n))[:12]
            else:
                return ""
            for target in targets:
                if target not in names:
                    continue
                with z.open(target) as f:
                    try:
                        root = ET.parse(f).getroot()
                        chunk = ' '.join(el.text.strip() for el in root.iter() if el.text and el.text.strip())
                        if chunk:
                            texts.append(chunk)
                    except ET.ParseError:
                        pass
    except Exception:
        return ""
    combined = '\n'.join(texts)
    if len(combined) > 6000:
        combined = combined[:6000] + "\n[... truncated ...]"
    return combined


def extract_strings(path):
    try:
        with open(path, 'rb') as f:
            data = f.read(1024 * 1024)
        strings = []
        current = []
        for byte in data:
            if 32 <= byte <= 126:
                current.append(chr(byte))
            else:
                if len(current) >= 6:
                    strings.append(''.join(current))
                current = []
        if len(current) >= 6:
            strings.append(''.join(current))
        result = '\n'.join(strings[:200])
        if len(result) > MAX_STRINGS_LENGTH:
            result = result[:MAX_STRINGS_LENGTH] + "\n[... truncated ...]"
        return result if result else "[No printable strings found]"
    except Exception as e:
        return f"[String extraction error: {e}]"


def _post_openai_compat(url, api_key, model, system_prompt, user_content, extra_headers=None):
    """Generic OpenAI-compatible POST. Returns response text or raises."""
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    if extra_headers:
        headers.update(extra_headers)
    resp = requests.post(
        url,
        headers=headers,
        json={
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user",   "content": user_content},
            ],
            "temperature": 0.1,
            "max_tokens": 1024,
        },
        timeout=60,
    )
    resp.raise_for_status()
    return resp.json()["choices"][0]["message"]["content"]


def call_llm(system_prompt, user_content):
    """Call DeepSeek directly, fall back to OpenRouter then Groq."""
    if not requests:
        return {"error": "requests library not available"}

    # ── 1. DeepSeek direct (primary) ──
    if DEEPSEEK_API_KEY:
        try:
            text = _post_openai_compat(DEEPSEEK_URL, DEEPSEEK_API_KEY, DEEPSEEK_MODEL,
                                       system_prompt, user_content)
            return {"text": text, "provider": "deepseek"}
        except Exception as e:
            print(f"DeepSeek error (trying OpenRouter): {e}", file=sys.stderr)

    # ── 2. OpenRouter fallback ──
    if OPENROUTER_API_KEY:
        try:
            text = _post_openai_compat(
                OPENROUTER_URL, OPENROUTER_API_KEY, OPENROUTER_MODEL,
                system_prompt, user_content,
                extra_headers={"HTTP-Referer": "https://github.com/hermes-scanner",
                               "X-Title": "Hermes Downloads Scanner"},
            )
            return {"text": text, "provider": "openrouter"}
        except Exception as e:
            print(f"OpenRouter error (trying Groq): {e}", file=sys.stderr)

    # ── 3. Groq fallback ──
    if GROQ_API_KEY:
        try:
            text = _post_openai_compat(GROQ_URL, GROQ_API_KEY, GROQ_MODEL,
                                       system_prompt, user_content)
            return {"text": text, "provider": "groq"}
        except Exception as e:
            return {"error": str(e)}

    return {"error": "No API key set. Set DEEPSEEK_API_KEY, OPENROUTER_API_KEY, or GROQ_API_KEY."}


def parse_analysis(text):
    """Parse structured LLM response robustly using regex."""
    result = {
        "risk_level": "⚠️ Unknown",
        "summary": "",
        "content_summary": "",
        "red_flags": [],
        "detail": "",
        "remediation": "No remediation provided.",
    }

    # RISK_LEVEL — match emoji variants
    m = re.search(r'RISK_LEVEL\s*:?\s*(.+)', text, re.IGNORECASE)
    if m:
        result["risk_level"] = m.group(1).strip()

    # WHAT_IT_DOES
    m = re.search(r'WHAT_IT_DOES\s*:?\s*(.+)', text, re.IGNORECASE)
    if m:
        result["summary"] = m.group(1).strip()

    # CONTENT_SUMMARY
    m = re.search(r'CONTENT_SUMMARY\s*:?\s*(.+)', text, re.IGNORECASE)
    if m:
        val = m.group(1).strip()
        result["content_summary"] = "" if val.lower() in ("n/a", "none", "na") else val

    # RED_FLAGS — grab everything between RED_FLAGS and SUMMARY
    m = re.search(r'RED_FLAGS\s*:?\s*(.*?)(?=\nSUMMARY|\nREMEDIATION|$)', text, re.IGNORECASE | re.DOTALL)
    if m:
        flags_raw = m.group(1).strip()
        if flags_raw and flags_raw.lower() != "none detected":
            parts = [p.strip().lstrip('-').strip() for p in re.split(r'[,\n]+', flags_raw) if p.strip()]
            result["red_flags"] = [p for p in parts if p]
        else:
            result["red_flags"] = []

    # SUMMARY block
    m = re.search(r'SUMMARY\s*:?\s*(.*?)(?=\nREMEDIATION|$)', text, re.IGNORECASE | re.DOTALL)
    if m:
        result["detail"] = m.group(1).strip()
        if not result["summary"]:
            result["summary"] = result["detail"][:200]

    # REMEDIATION block
    m = re.search(r'REMEDIATION\s*:?\s*(.*?)(?=---|$)', text, re.IGNORECASE | re.DOTALL)
    if m:
        result["remediation"] = m.group(1).strip()

    # Fallback summary
    if not result["summary"]:
        result["summary"] = text[:200]

    return result


def analyze_file(path):
    name = Path(path).name
    ext = Path(path).suffix.lower()
    meta = get_file_metadata(path)
    file_hash = get_file_hash(path)

    report = {
        "filename": name,
        "path": path,
        "size": meta.get("size_str", "?"),
        "hash_sha256": file_hash,
        "modified": meta.get("modified", "?"),
        "file_type": "unknown",
        "risk_level": "⚠️ Unknown",
        "summary": "",
        "content_summary": "",
        "red_flags": [],
        "detail": "",
        "vt": None,
    }

    # ── VirusTotal hash check (fast, before LLM) ──
    vt = check_virustotal(file_hash)
    report["vt"] = vt
    if vt and vt.get("found") and vt.get("malicious", 0) > 0:
        # Pre-populate risk from VT — LLM analysis will still run for detail
        report["risk_level"] = "🔴 DANGEROUS"

    # ── Determine content to send to LLM ──
    content_for_analysis = ""
    analysis_type = ""

    if ext in EXECUTABLE_EXTENSIONS or name.endswith(('.exe', '.msi', '.dll', '.jar')):
        report["file_type"] = "executable"
        analysis_type = "executable binary"
        strings = extract_strings(path)
        content_for_analysis = (
            f"File metadata:\nSize: {report['size']}\nSHA-256: {file_hash}\n\n"
            f"Extracted strings:\n{strings[:8000]}"
        )

    elif ext in ARCHIVE_EXTENSIONS or any(name.lower().endswith(e) for e in ('.tar.gz', '.tgz', '.tar.bz2', '.tar.xz')):
        report["file_type"] = "archive"
        analysis_type = "archive"
        contents = list_archive_contents(path)
        content_for_analysis = "Archive contents:\n" + "\n".join(contents[:100])

    elif is_text_file(path):
        report["file_type"] = "text/code"
        analysis_type = "text/code file"
        content_for_analysis = read_file_content(path)

    elif ext in ('.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp', '.svg', '.ico'):
        report["file_type"] = "image"
        analysis_type = "image file"
        content_for_analysis = f"Image file: {name}\nSize: {report['size']}\nSHA-256: {file_hash}"

    elif ext in ('.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx'):
        report["file_type"] = "document"
        analysis_type = "document"
        office_text = extract_office_text(path) if ext in ('.docx', '.xlsx', '.pptx') else ""
        if office_text:
            content_for_analysis = (
                f"Document file: {name}\nSize: {report['size']}\n\n"
                f"Extracted document text:\n{office_text}"
            )
        else:
            content_for_analysis = (
                f"Document file: {name}\nSize: {report['size']}\nSHA-256: {file_hash}\n"
                "[Binary document — check for embedded macros or scripts]"
            )

    elif ext in ('.mp4', '.avi', '.mkv', '.mov', '.wmv', '.flv', '.webm', '.mp3', '.wav', '.flac', '.m4a', '.ogg'):
        report["file_type"] = "media"
        analysis_type = "media file"
        content_for_analysis = f"Media file: {name}\nSize: {report['size']}\nSHA-256: {file_hash}"

    else:
        report["file_type"] = "unknown"
        analysis_type = "unknown file"
        try:
            with open(path, 'rb') as f:
                chunk = f.read(1024)
            if b'\x00' not in chunk:
                content_for_analysis = read_file_content(path)
                report["file_type"] = "text (detected)"
                analysis_type = "text file (detected)"
            else:
                strings = extract_strings(path)
                content_for_analysis = f"Binary file - extracted strings:\n{strings[:8000]}"
                analysis_type = "binary file"
        except:
            content_for_analysis = f"File: {name}\nSize: {report['size']}\nSHA-256: {file_hash}"

    # Prepend VT result to LLM context if available
    if vt and vt.get("found"):
        vt_context = f"[VirusTotal] {vt['summary']}"
        if vt.get("name"):
            vt_context += f" | Known as: {vt['name']}"
        content_for_analysis = vt_context + "\n\n" + content_for_analysis

    # ── Send to LLM ──
    system_prompt = """You are a cybersecurity file analysis assistant. Analyze the provided file data and return a structured risk assessment.

CALIBRATION — most downloaded files are safe. Apply these defaults unless you see concrete evidence otherwise:
- Images (.jpg, .png, .gif, .svg, etc.): 🟢 SAFE — image data poses no executable threat
- Media (.mp4, .mp3, .wav, .mkv, etc.): 🟢 SAFE — media files are not executable
- Office documents (.docx, .xlsx, .pptx, .pdf): 🟢 SAFE unless macros, embedded scripts, or suspicious URLs are present
- Archives (.zip, .tar, etc.): assess the contents, but an archive of normal files is 🟢 SAFE
- Source code / scripts (.py, .js, .sh, .ps1): use 🟡 SUSPICIOUS only if the code contains obfuscated payloads, hardcoded credentials, or clearly malicious logic — not just because it's code
- Executables (.exe, .dll, .msi): flag 🟡 SUSPICIOUS if strings suggest malicious behavior; flag 🔴 DANGEROUS only for confirmed malware signatures or definitive threat indicators

Use 🟡 SUSPICIOUS only when there is a concrete, specific reason — not just "it could theoretically be misused." Use 🔴 DANGEROUS only for clear, evidence-based threats.

Look for actual evidence of:
- Obfuscated code, base64/hex encoded payloads being decoded at runtime
- Hardcoded C2 IP addresses or domain callbacks in executable code
- Registry persistence, process injection, privilege escalation
- Data exfiltration (sending files/keystrokes to remote hosts)
- Known malware signatures (Mimikatz, Cobalt Strike, etc.)

Return your analysis in this EXACT format (no extra lines between fields):
RISK_LEVEL: (one of) 🟢 SAFE | 🟡 SUSPICIOUS | 🔴 DANGEROUS
WHAT_IT_DOES: (1-2 sentences describing what this file appears to be)
CONTENT_SUMMARY: (If readable document/text content was provided: 1-2 sentences on what the document is actually about — topic, subject, key figures, purpose. If no readable content: "N/A")
RED_FLAGS: (comma-separated list of specific, evidence-based concerns, or "None detected")
SUMMARY: (1 paragraph risk assessment)
REMEDIATION: (If SUSPICIOUS or DANGEROUS: numbered steps to remove/contain/quarantine. If SAFE: "No action needed.")"""

    result = call_llm(system_prompt, content_for_analysis[:15000])

    if "error" in result:
        report["analysis_error"] = result["error"]
        report["risk_level"] = "❓ Analysis failed"
        report["summary"] = f"Could not analyze: {result['error']}"
    else:
        parsed = parse_analysis(result["text"])
        # Only override VT-determined danger if LLM is also sure
        if vt and vt.get("malicious", 0) > 0:
            report["risk_level"] = "🔴 DANGEROUS"
        else:
            report["risk_level"] = parsed["risk_level"]
        report["summary"] = parsed["summary"]
        report["content_summary"] = parsed["content_summary"]
        report["red_flags"] = parsed["red_flags"]
        report["detail"] = parsed["detail"]
        report["remediation"] = parsed["remediation"]

    return report


# ── Notifications ────────────────────────────────────────────────────

def _risk_to_key(risk_level: str) -> str:
    rl = risk_level.lower()
    if "dangerous" in rl or "danger" in rl:
        return "dangerous"
    if "suspicious" in rl:
        return "suspicious"
    if "safe" in rl:
        return "safe"
    return "unknown"


def show_notification(report):
    """Show a topmost WinForms popup that interrupts the screen until dismissed."""
    risk_key   = _risk_to_key(report.get("risk_level", ""))
    risk_label = report.get("risk_level", "Unknown")
    filename   = report["filename"]
    summary    = report.get("summary", "")[:300]
    content_summary = report.get("content_summary", "")

    red_flags = [f for f in report.get("red_flags", []) if f and f.lower() != "none detected"]

    vt = report.get("vt")
    vt_line = ""
    if vt and vt.get("found") and vt.get("malicious", 0) > 0:
        vt_line = f"VirusTotal: {vt['summary']}"

    report_dir = REPORT_DIR

    # Colours per risk level
    colour_map = {
        "dangerous":  ("220,20,20",   "255,255,255", "180,0,0"),    # red
        "suspicious": ("255,160,0",   "0,0,0",       "210,120,0"),  # amber
        "safe":       ("30,160,60",   "255,255,255", "20,120,40"),  # green
        "unknown":    ("80,80,80",    "255,255,255", "50,50,50"),   # grey
    }
    bg, fg, header_bg = colour_map.get(risk_key, colour_map["unknown"])

    icon_map = {"dangerous": "X", "suspicious": "!", "safe": "OK", "unknown": "?"}
    icon_char = icon_map.get(risk_key, "?")

    flags_text = "\n".join(f"  - {f}" for f in red_flags[:6]) if red_flags else "  None detected"

    data = {
        "riskLabel":      risk_label,
        "filename":       filename,
        "summary":        summary,
        "contentSummary": content_summary,
        "flagsText":      flags_text,
        "vtLine":         vt_line,
        "reportDir":      report_dir,
        "bg":             bg,
        "fg":             fg,
        "headerBg":       header_bg,
        "iconChar":       icon_char,
    }

    json_path = ps_path = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as tf:
            json.dump(data, tf, ensure_ascii=False)
            json_path = tf.name

        ps_script = r"""
param([string]$JsonPath)
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$d = Get-Content $JsonPath -Encoding UTF8 | ConvertFrom-Json
Remove-Item $JsonPath -ErrorAction SilentlyContinue

function Make-Color([string]$csv) {
    $p = $csv -split ','
    [System.Drawing.Color]::FromArgb([int]$p[0],[int]$p[1],[int]$p[2])
}

$bgColor     = Make-Color $d.bg
$fgColor     = Make-Color $d.fg
$headerColor = Make-Color $d.headerBg

# ── Form ────────────────────────────────────────────────────────────
$form = New-Object System.Windows.Forms.Form
$form.Text            = "Hermes Security Scanner"
$form.Size            = New-Object System.Drawing.Size(560, 480)
$form.StartPosition   = "CenterScreen"
$form.TopMost         = $true
$form.FormBorderStyle = "FixedDialog"
$form.MaximizeBox     = $false
$form.MinimizeBox     = $false
$form.BackColor       = [System.Drawing.Color]::FromArgb(30,30,30)

# ── Header panel ────────────────────────────────────────────────────
$header = New-Object System.Windows.Forms.Panel
$header.Size      = New-Object System.Drawing.Size(560, 80)
$header.Location  = New-Object System.Drawing.Point(0, 0)
$header.BackColor = $headerColor

$iconLabel = New-Object System.Windows.Forms.Label
$iconLabel.Text      = $d.iconChar
$iconLabel.Font      = New-Object System.Drawing.Font("Segoe UI", 28, [System.Drawing.FontStyle]::Bold)
$iconLabel.ForeColor = $fgColor
$iconLabel.Size      = New-Object System.Drawing.Size(70, 70)
$iconLabel.Location  = New-Object System.Drawing.Point(10, 5)
$iconLabel.TextAlign = "MiddleCenter"

$riskLabel = New-Object System.Windows.Forms.Label
$riskLabel.Text      = $d.riskLabel
$riskLabel.Font      = New-Object System.Drawing.Font("Segoe UI", 18, [System.Drawing.FontStyle]::Bold)
$riskLabel.ForeColor = $fgColor
$riskLabel.Size      = New-Object System.Drawing.Size(460, 40)
$riskLabel.Location  = New-Object System.Drawing.Point(85, 8)

$subLabel = New-Object System.Windows.Forms.Label
$subLabel.Text      = "Hermes Downloads Scanner"
$subLabel.Font      = New-Object System.Drawing.Font("Segoe UI", 9)
$subLabel.ForeColor = [System.Drawing.Color]::FromArgb(200,200,200)
$subLabel.Size      = New-Object System.Drawing.Size(460, 20)
$subLabel.Location  = New-Object System.Drawing.Point(87, 50)

$header.Controls.AddRange(@($iconLabel, $riskLabel, $subLabel))

# ── Body ────────────────────────────────────────────────────────────
$bodyFont   = New-Object System.Drawing.Font("Segoe UI", 10)
$labelFont  = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
$mutedColor = [System.Drawing.Color]::FromArgb(160,160,160)
$whiteColor = [System.Drawing.Color]::FromArgb(230,230,230)

function Add-Label($text, $x, $y, $w, $h, $font, $color) {
    $l = New-Object System.Windows.Forms.Label
    $l.Text      = $text
    $l.Font      = $font
    $l.ForeColor = $color
    $l.Size      = New-Object System.Drawing.Size($w, $h)
    $l.Location  = New-Object System.Drawing.Point($x, $y)
    $form.Controls.Add($l)
}

Add-Label "FILE"     20 95  80 18 $labelFont $mutedColor
Add-Label $d.filename 20 113 520 20 $bodyFont  $whiteColor

Add-Label "ANALYSIS" 20 143 80 18 $labelFont $mutedColor
$summaryBox = New-Object System.Windows.Forms.RichTextBox
$summaryBox.Text      = $d.summary
$summaryBox.Font      = $bodyFont
$summaryBox.ForeColor = $whiteColor
$summaryBox.BackColor = [System.Drawing.Color]::FromArgb(45,45,45)
$summaryBox.Size      = New-Object System.Drawing.Size(520, 80)
$summaryBox.Location  = New-Object System.Drawing.Point(20, 161)
$summaryBox.ReadOnly  = $true
$summaryBox.BorderStyle = "None"
$summaryBox.ScrollBars  = "Vertical"
$form.Controls.Add($summaryBox)

$flagsTop = 250
if ($d.contentSummary -ne "") {
    Add-Label "ABOUT" 20 250 80 18 $labelFont $mutedColor
    $aboutBox = New-Object System.Windows.Forms.RichTextBox
    $aboutBox.Text      = $d.contentSummary
    $aboutBox.Font      = $bodyFont
    $aboutBox.ForeColor = [System.Drawing.Color]::FromArgb(180,220,255)
    $aboutBox.BackColor = [System.Drawing.Color]::FromArgb(45,45,45)
    $aboutBox.Size      = New-Object System.Drawing.Size(520, 45)
    $aboutBox.Location  = New-Object System.Drawing.Point(20, 268)
    $aboutBox.ReadOnly  = $true
    $aboutBox.BorderStyle = "None"
    $form.Controls.Add($aboutBox)
    $flagsTop = 320
}

Add-Label "RED FLAGS" 20 $flagsTop 100 18 $labelFont $mutedColor
$flagsBox = New-Object System.Windows.Forms.RichTextBox
$flagsBox.Text      = $d.flagsText
$flagsBox.Font      = New-Object System.Drawing.Font("Consolas", 9)
$flagsBox.ForeColor = [System.Drawing.Color]::FromArgb(255,180,80)
$flagsBox.BackColor = [System.Drawing.Color]::FromArgb(45,45,45)
$flagsBox.Size      = New-Object System.Drawing.Size(520, 65)
$flagsBox.Location  = New-Object System.Drawing.Point(20, ($flagsTop + 18))
$flagsBox.ReadOnly  = $true
$flagsBox.BorderStyle = "None"
$form.Controls.Add($flagsBox)

$vtTop = $flagsTop + 90
if ($d.vtLine -ne "") {
    Add-Label $d.vtLine 20 $vtTop 520 18 $bodyFont ([System.Drawing.Color]::FromArgb(255,100,100))
}

# ── Buttons ─────────────────────────────────────────────────────────
$btnDismiss = New-Object System.Windows.Forms.Button
$btnDismiss.Text      = "Dismiss"
$btnDismiss.Size      = New-Object System.Drawing.Size(120, 36)
$btnDismiss.Location  = New-Object System.Drawing.Point(310, 400)
$btnDismiss.BackColor = [System.Drawing.Color]::FromArgb(60,60,60)
$btnDismiss.ForeColor = $whiteColor
$btnDismiss.FlatStyle = "Flat"
$btnDismiss.Add_Click({ $form.Close() })

$btnReport = New-Object System.Windows.Forms.Button
$btnReport.Text      = "Open Reports"
$btnReport.Size      = New-Object System.Drawing.Size(120, 36)
$btnReport.Location  = New-Object System.Drawing.Point(440, 400)
$btnReport.BackColor = $headerColor
$btnReport.ForeColor = $fgColor
$btnReport.FlatStyle = "Flat"
$btnReport.Add_Click({ Start-Process "explorer.exe" $d.reportDir; $form.Close() })

$form.Controls.AddRange(@($header, $btnDismiss, $btnReport))

# Play alert sound then show
[System.Media.SystemSounds]::Exclamation.Play()
$form.Add_Shown({ $form.Activate() })
[void]$form.ShowDialog()
"""

        with tempfile.NamedTemporaryFile(mode='w', suffix='.ps1', delete=False, encoding='utf-8') as psf:
            psf.write(ps_script)
            ps_path = psf.name

        # No CREATE_NO_WINDOW — the popup IS the window
        subprocess.Popen(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-File", ps_path, "-JsonPath", json_path],
        )
        return True

    except Exception as e:
        print(f"Notification error: {e}", file=sys.stderr)
        for p in filter(None, [json_path, ps_path]):
            try:
                os.unlink(p)
            except:
                pass
        return False


def show_summary_notification(reports):
    """Show a single summary popup listing all scanned files with their risk levels."""
    if not reports:
        return

    counts = {"safe": 0, "suspicious": 0, "dangerous": 0, "unknown": 0}
    for r in reports:
        counts[_risk_to_key(r.get("risk_level", ""))] += 1

    has_threat = counts["dangerous"] > 0 or counts["suspicious"] > 0
    if has_threat:
        header_bg = "220,20,20" if counts["dangerous"] > 0 else "255,160,0"
        fg = "255,255,255"
        icon_char = "!" if counts["suspicious"] > 0 and counts["dangerous"] == 0 else "X"
        header_text = "Threats Detected" if counts["dangerous"] > 0 else "Suspicious Files Found"
    else:
        header_bg = "30,160,60"
        fg = "255,255,255"
        icon_char = "OK"
        header_text = "All Files Safe"

    total = len(reports)
    subtitle = f"{total} file{'s' if total != 1 else ''} scanned"
    count_parts = []
    if counts["dangerous"]:  count_parts.append(f"{counts['dangerous']} dangerous")
    if counts["suspicious"]: count_parts.append(f"{counts['suspicious']} suspicious")
    if counts["safe"]:       count_parts.append(f"{counts['safe']} safe")
    if counts["unknown"]:    count_parts.append(f"{counts['unknown']} unknown")
    subtitle += "  —  " + ", ".join(count_parts) if count_parts else ""

    rank = {"dangerous": 0, "suspicious": 1, "safe": 2, "unknown": 3}
    sorted_reports = sorted(reports, key=lambda r: rank.get(_risk_to_key(r.get("risk_level", "")), 3))

    rows = []
    for r in sorted_reports:
        rk = _risk_to_key(r.get("risk_level", ""))
        emoji = {"dangerous": "[!]", "suspicious": "[?]", "safe": "[OK]", "unknown": "[?]"}.get(rk, "[?]")
        name = r["filename"][:48]
        rows.append(f"{emoji}  {name}")
        cs = r.get("content_summary", "")
        if cs:
            rows.append(f"     {cs[:110]}")

    files_text = "\n".join(rows)
    report_dir = REPORT_DIR

    data = {
        "headerText": header_text,
        "subtitle":   subtitle,
        "filesText":  files_text,
        "reportDir":  report_dir,
        "headerBg":   header_bg,
        "fg":         fg,
        "iconChar":   icon_char,
        "hasThreats": str(has_threat).lower(),
    }

    ps_script = r"""
param([string]$JsonPath)
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$d = Get-Content $JsonPath -Encoding UTF8 | ConvertFrom-Json
Remove-Item $JsonPath -ErrorAction SilentlyContinue

function Make-Color([string]$csv) {
    $p = $csv -split ','
    [System.Drawing.Color]::FromArgb([int]$p[0],[int]$p[1],[int]$p[2])
}

$headerColor = Make-Color $d.headerBg
$fgColor     = Make-Color $d.fg
$whiteColor  = [System.Drawing.Color]::FromArgb(230,230,230)
$mutedColor  = [System.Drawing.Color]::FromArgb(160,160,160)

$form = New-Object System.Windows.Forms.Form
$form.Text            = "Hermes Security Scanner - Summary"
$form.Size            = New-Object System.Drawing.Size(620, 660)
$form.StartPosition   = "CenterScreen"
$form.TopMost         = $true
$form.FormBorderStyle = "Sizable"
$form.MinimumSize     = New-Object System.Drawing.Size(500, 400)
$form.BackColor       = [System.Drawing.Color]::FromArgb(30,30,30)

$header = New-Object System.Windows.Forms.Panel
$header.Size      = New-Object System.Drawing.Size(620, 80)
$header.Location  = New-Object System.Drawing.Point(0, 0)
$header.BackColor = $headerColor

$iconLabel = New-Object System.Windows.Forms.Label
$iconLabel.Text      = $d.iconChar
$iconLabel.Font      = New-Object System.Drawing.Font("Segoe UI", 22, [System.Drawing.FontStyle]::Bold)
$iconLabel.ForeColor = $fgColor
$iconLabel.Size      = New-Object System.Drawing.Size(70, 70)
$iconLabel.Location  = New-Object System.Drawing.Point(10, 5)
$iconLabel.TextAlign = "MiddleCenter"

$titleLabel = New-Object System.Windows.Forms.Label
$titleLabel.Text      = $d.headerText
$titleLabel.Font      = New-Object System.Drawing.Font("Segoe UI", 16, [System.Drawing.FontStyle]::Bold)
$titleLabel.ForeColor = $fgColor
$titleLabel.Size      = New-Object System.Drawing.Size(420, 35)
$titleLabel.Location  = New-Object System.Drawing.Point(85, 8)

$subtitleLabel = New-Object System.Windows.Forms.Label
$subtitleLabel.Text      = $d.subtitle
$subtitleLabel.Font      = New-Object System.Drawing.Font("Segoe UI", 9)
$subtitleLabel.ForeColor = [System.Drawing.Color]::FromArgb(200,200,200)
$subtitleLabel.Size      = New-Object System.Drawing.Size(420, 22)
$subtitleLabel.Location  = New-Object System.Drawing.Point(87, 48)

$header.Controls.AddRange(@($iconLabel, $titleLabel, $subtitleLabel))

$bodyFont  = New-Object System.Drawing.Font("Segoe UI", 10)
$labelFont = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)

$filesLabel = New-Object System.Windows.Forms.Label
$filesLabel.Text      = "SCANNED FILES"
$filesLabel.Font      = $labelFont
$filesLabel.ForeColor = $mutedColor
$filesLabel.Size      = New-Object System.Drawing.Size(580, 18)
$filesLabel.Location  = New-Object System.Drawing.Point(20, 95)
$filesLabel.Anchor    = "Top,Left,Right"

$filesBox = New-Object System.Windows.Forms.RichTextBox
$filesBox.Text        = $d.filesText
$filesBox.Font        = New-Object System.Drawing.Font("Consolas", 10)
$filesBox.ForeColor   = $whiteColor
$filesBox.BackColor   = [System.Drawing.Color]::FromArgb(45,45,45)
$filesBox.Size        = New-Object System.Drawing.Size(580, 460)
$filesBox.Location    = New-Object System.Drawing.Point(20, 115)
$filesBox.ReadOnly    = $true
$filesBox.BorderStyle = "None"
$filesBox.ScrollBars  = "Vertical"
$filesBox.Anchor      = "Top,Bottom,Left,Right"

$btnDismiss = New-Object System.Windows.Forms.Button
$btnDismiss.Text      = "Dismiss"
$btnDismiss.Size      = New-Object System.Drawing.Size(110, 34)
$btnDismiss.Location  = New-Object System.Drawing.Point(380, 588)
$btnDismiss.BackColor = [System.Drawing.Color]::FromArgb(60,60,60)
$btnDismiss.ForeColor = $whiteColor
$btnDismiss.FlatStyle = "Flat"
$btnDismiss.Anchor    = "Bottom,Right"
$btnDismiss.Add_Click({ $form.Close() })

$btnReport = New-Object System.Windows.Forms.Button
$btnReport.Text      = "Open Reports"
$btnReport.Size      = New-Object System.Drawing.Size(110, 34)
$btnReport.Location  = New-Object System.Drawing.Point(500, 588)
$btnReport.BackColor = $headerColor
$btnReport.ForeColor = $fgColor
$btnReport.FlatStyle = "Flat"
$btnReport.Anchor    = "Bottom,Right"
$btnReport.Add_Click({ Start-Process "explorer.exe" $d.reportDir; $form.Close() })

$form.Controls.AddRange(@($header, $filesLabel, $filesBox, $btnDismiss, $btnReport))

if ($d.hasThreats -eq "true") {
    [System.Media.SystemSounds]::Exclamation.Play()
} else {
    [System.Media.SystemSounds]::Asterisk.Play()
}
$form.Add_Shown({ $form.Activate() })
[void]$form.ShowDialog()
"""

    json_path = ps_path = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as tf:
            json.dump(data, tf, ensure_ascii=False)
            json_path = tf.name
        with tempfile.NamedTemporaryFile(mode='w', suffix='.ps1', delete=False, encoding='utf-8') as psf:
            psf.write(ps_script)
            ps_path = psf.name
        subprocess.Popen(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-File", ps_path, "-JsonPath", json_path],
        )
    except Exception as e:
        print(f"Summary notification error: {e}", file=sys.stderr)
        for p in filter(None, [json_path, ps_path]):
            try:
                os.unlink(p)
            except:
                pass


# ── Report saving ────────────────────────────────────────────────────

def save_report(report):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_name = re.sub(r'[^\w\-_. ]', '_', report["filename"])
    report_path = os.path.join(REPORT_DIR, f"{timestamp}_{safe_name}.md")

    flags = [f for f in report.get("red_flags", []) if f and f.lower() != "none detected"]
    red_flags_text = "\n".join(f"- {f}" for f in flags) if flags else "None detected"

    vt = report.get("vt")
    vt_section = ""
    if vt:
        if vt.get("found"):
            vt_section = (
                f"\n## VirusTotal\n"
                f"**Result:** {vt.get('summary', 'N/A')}\n"
                f"**Known as:** {vt.get('name', 'N/A')}\n"
                f"**Engines:** {vt.get('total_engines', '?')} scanned, "
                f"{vt.get('malicious', 0)} malicious, {vt.get('suspicious', 0)} suspicious\n"
            )
        else:
            vt_section = f"\n## VirusTotal\n{vt.get('message', 'Not checked')}\n"

    about_section = ""
    if report.get("content_summary"):
        about_section = f"\n## About This Document\n{report['content_summary']}\n"

    content = f"""# Security Scan Report
**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
**File:** {report['filename']}
**Path:** `{report['path']}`
**Size:** {report['size']}
**Modified:** {report['modified']}
**SHA-256:** `{report['hash_sha256']}`
**File Type:** {report['file_type']}

## Risk Assessment
**Risk Level:** {report['risk_level']}
{vt_section}
## What It Does
{report['summary']}
{about_section}
## Red Flags
{red_flags_text}

## Detailed Analysis
{report.get('detail', 'N/A')}

## Remediation Plan
{report.get('remediation', 'N/A')}
"""

    with open(report_path, 'w', encoding='utf-8') as f:
        f.write(content)

    return report_path


# ── Main ─────────────────────────────────────────────────────────────

def main():
    if not DEEPSEEK_API_KEY and not OPENROUTER_API_KEY and not GROQ_API_KEY:
        print("ERROR: Set DEEPSEEK_API_KEY (or OPENROUTER_API_KEY / GROQ_API_KEY as fallback)", file=sys.stderr)
        sys.exit(1)

    if DEEPSEEK_API_KEY:
        active = f"DeepSeek direct | model: {DEEPSEEK_MODEL}"
    elif OPENROUTER_API_KEY:
        active = f"OpenRouter | model: {OPENROUTER_MODEL}"
    else:
        active = f"Groq fallback | model: {GROQ_MODEL}"
    print(f"Provider: {active}")

    state = load_state()
    new_files = get_new_files(state)

    if not new_files:
        return

    # Sort newest first so we analyze the most recent files within the per-run cap
    new_files.sort(key=lambda p: os.path.getmtime(p), reverse=True)

    # First run: baseline existing files silently without analyzing
    if not state.get("initialized"):
        state["initialized"] = True
        update_state(state, new_files)
        return

    # Cap per-run to avoid flooding Groq API; take newest 3
    candidates = []
    for path in new_files:
        name = Path(path).name
        if name.endswith(('.tmp', '.crdownload', '.part')) or name.startswith('.'):
            continue
        candidates.append(path)
        if len(candidates) >= 3:
            break

    reports = []
    for path in candidates:
        report = analyze_file(path)
        reports.append(report)
        save_report(report)
        # Only pop individual alerts for suspicious/dangerous files
        if _risk_to_key(report.get("risk_level", "")) in ("suspicious", "dangerous"):
            show_notification(report)

    update_state(state, new_files)

    if reports:
        show_summary_notification(reports)

    if reports:
        # Sort output: dangerous first, then suspicious, then safe
        rank = {"dangerous": 0, "suspicious": 1, "safe": 2, "unknown": 3}
        reports.sort(key=lambda r: rank.get(_risk_to_key(r.get("risk_level", "")), 3))

        out = sys.stdout
        if hasattr(out, 'reconfigure'):
            out.reconfigure(encoding='utf-8', errors='replace')

        print(f"[SCAN] Downloads Security Scan - {datetime.now().strftime('%H:%M:%S')}")
        print(f"Files analyzed: {len(reports)}")
        print()
        for r in reports:
            vt = r.get("vt")
            vt_tag = ""
            if vt and vt.get("found") and vt.get("malicious", 0) > 0:
                vt_tag = f" [VT: {vt['summary']}]"
            print(f"  {r['risk_level']} {r['filename'][:60]}{vt_tag}")
            print(f"  > {r['summary'][:120]}")
            if r.get("content_summary"):
                print(f"  [about] {r['content_summary'][:120]}")
            for flag in r.get("red_flags", [])[:3]:
                if flag and flag.lower() != "none detected":
                    print(f"  [!] {flag[:100]}")
            if r.get("remediation") and "no action needed" not in r["remediation"].lower() and "safe" not in r.get("risk_level", "").lower():
                first_line = r["remediation"].split('\n')[0][:120]
                print(f"  [fix] {first_line}")
            print()
        print(f"[reports] {REPORT_DIR}")


if __name__ == "__main__":
    main()
