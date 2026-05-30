# Hermes Downloads Scanner

An AI-powered security scanner that watches your Windows Downloads folder and pops up an interrupting alert the moment a new file lands — analysed by DeepSeek, colour-coded by risk, with a step-by-step remediation plan.

---

## How It Works

```
New file in Downloads
        │
        ▼
  Every 5 minutes (Task Scheduler)
        │
        ▼
  SHA-256 hash  ──►  VirusTotal lookup (optional)
        │
        ▼
  Content extraction
  ├── .ps1 / .py / .js  → read full source
  ├── .exe / .dll       → extract ASCII strings
  ├── .zip / .tar       → list archive contents
  └── .pdf / .docx      → metadata + macro check
        │
        ▼
  DeepSeek AI analysis
        │
        ▼
  ┌─────────────────────────────────┐
  │   INTERRUPTING POPUP            │
  │   🔴 DANGEROUS                  │
  │   svchost32_update.ps1          │
  │                                 │
  │   Process injection into        │
  │   lsass.exe detected...         │
  │                                 │
  │   Red Flags:                    │
  │   - VirtualAllocEx/WriteProcess │
  │   - Registry persistence        │
  │   - C2 exfiltration endpoint    │
  │                                 │
  │   [Dismiss]   [Open Reports]    │
  └─────────────────────────────────┘
        │
        ▼
  Markdown report saved to disk
```

---

## Features

- **Real-time monitoring** — Windows Task Scheduler checks Downloads every 5 minutes
- **AI analysis** — DeepSeek V3 reads file content/strings and reasons about intent
- **VirusTotal integration** — SHA-256 hash checked against 70+ AV engines (optional)
- **Interrupting popup** — topmost WinForms dialog, colour-coded by risk level, plays system sound
- **Detailed reports** — markdown file saved per scan with full analysis + remediation plan
- **Fallback chain** — DeepSeek → OpenRouter → Groq if primary API is down
- **Injection-safe** — all user-controlled strings passed via JSON sidecar, never interpolated into PowerShell

### Risk Levels

| Level | Popup Colour | Sound | Example |
|-------|-------------|-------|---------|
| 🔴 DANGEROUS | Red | Exclamation | Process injection, C2 beaconing, credential dump |
| 🟡 SUSPICIOUS | Amber | Exclamation | Obfuscated code, unusual network strings |
| 🟢 SAFE | Green | Asterisk | Known-clean installer, document, media |

---

## Quick Start

### Prerequisites
- Windows 10/11
- Python 3.9+
- [DeepSeek API key](https://platform.deepseek.com) (free tier available)
- *(Optional)* [VirusTotal API key](https://www.virustotal.com/gui/my-apikey) — free, 500 lookups/day

### Install

```powershell
git clone https://github.com/THEA1GUY/hermes-scanner.git
cd hermes-scanner
powershell -ExecutionPolicy Bypass -File setup.ps1
```

The setup script will:
1. Install Python dependencies
2. Ask for your API keys and save them to Windows user environment
3. Register the Task Scheduler job (every 5 minutes, survives reboots)
4. Baseline your existing Downloads folder (no alerts for old files)

### Manual run

```powershell
$env:DEEPSEEK_API_KEY = "your-key-here"
python downloads_scanner.py
```

---

## Configuration

All config via environment variables — no hardcoded secrets.

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `DEEPSEEK_API_KEY` | Yes | — | DeepSeek direct API key |
| `SCANNER_MODEL` | No | `deepseek-chat` | Model to use |
| `VIRUSTOTAL_API_KEY` | No | — | Enables VT hash lookup |
| `OPENROUTER_API_KEY` | No | — | Fallback provider |
| `GROQ_API_KEY` | No | — | Second fallback provider |

---

## File Support

| Type | Analysis method |
|------|----------------|
| Scripts (`.ps1`, `.py`, `.js`, `.sh`, …) | Full source read |
| Executables (`.exe`, `.dll`, `.msi`) | ASCII string extraction |
| Archives (`.zip`, `.tar.gz`, …) | Contents listing |
| Documents (`.pdf`, `.docx`, `.xlsx`) | Metadata + macro check |
| Images, media | Metadata only |
| Unknown binaries | String extraction fallback |

---

## Reports

Each scan produces a markdown report at `.downloads_scanner/reports/YYYYMMDD_HHMMSS_filename.md`:

```markdown
# Security Scan Report
**Risk Level:** 🔴 DANGEROUS

## What It Does
PowerShell script that performs process injection into lsass.exe...

## Red Flags
- Process injection into lsass.exe
- Base64-encoded PE payload
- Registry Run key persistence
- C2 exfiltration to 185.220.101.47

## Remediation Plan
1. Isolate system from network immediately
2. Kill PowerShell process
3. Remove registry Run key "WindowsSecurityUpdate"
...
```

---

## Success Metrics

See [docs/metrics.md](docs/metrics.md) for the full evaluation framework.

| Metric | Target |
|--------|--------|
| Precision | > 85% |
| Recall | > 90% |
| Time to Detection | < 5 min |
| False Positive Rate | < 10% |
| API Reliability | > 95% |

---

## Utility Scripts

| Script | Purpose |
|--------|---------|
| `utils/disk_scan.py` | Scan all drives for large/old files |
| `utils/find_large_files.py` | Find files over a size threshold |
| `utils/temp_cleanup.py` | Clear temp directories |
| `utils/downloads_cleanup.py` | Remove known duplicate/old installers |
| `utils/docker_git_cleanup.py` | Prune Docker images and stale git branches |
| `utils/check_space.py` | Quick disk space report |
| `utils/check_docker.ps1` | Docker health check |

---

## Architecture

```
hermes-scanner/
├── downloads_scanner.py   # Core scanner + AI analysis + popup
├── setup.ps1              # One-command Windows setup
├── requirements.txt
├── utils/                 # Standalone maintenance tools
└── docs/
    └── metrics.md         # Evaluation framework
```

State files (known file hashes, reports, logs) are stored in `.downloads_scanner/` — excluded from version control.

---

## Security Notes

- API keys are stored in Windows user-level environment variables, never in files
- PowerShell notifications use a JSON sidecar pattern — no string interpolation of user data into PS code
- The scanner reads files but never executes them
- All analysis is done by the AI model — no local signature database

---

Built with [DeepSeek](https://platform.deepseek.com) · [VirusTotal API](https://developers.virustotal.com) · Windows Task Scheduler
