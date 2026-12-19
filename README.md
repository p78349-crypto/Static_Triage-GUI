# Static_Triage-GUI v0.4.0 — 5-Tool Security Inspection Suite

[한국어 (Korean)](./README.ko.md) · **Powered by 5 Open-Source Tools: [Decepticon](https://github.com/BitterSecurity/Decepticon) + [REA](https://github.com/morluto/rea) + [CAPA](https://github.com/mandiant/capa) + [FLOSS](https://github.com/mandiant/flare-floss) + [YARA](https://github.com/VirusTotal/yara)**

A lightweight pure **Python 3.12 + Tkinter** security inspection GUI that **unifies 5 open-source reversing and malware-triage tools (Decepticon, REA, CAPA, FLOSS, and YARA)** into one sequential pipeline:
**Metadata/Packer (Decepticon) → PE Hardening/Certs (REA) → Capabilities (CAPA) → Obfuscated Strings (FLOSS) → Signature Rules (YARA)**.
Requires **zero third-party Python packages** or Docker, works offline on low-spec PCs, and discovers the 5 tool folders automatically.


![Static_Triage-GUI](./assets/screenshot.png)

## Key Features

- **Functional Ribbon UI**: `Control Panel`, `File Triage`, `Folder Audit`, `PC · Watch`, and `Settings · AI` tabs with **15 languages**, **5 localized themes**, **8px rounded buttons**, `F11` full screen, windowless `Start_GUI.vbs`, and daily `logs/`. Buttons, checkboxes, and result tabs show localized hover/click guidance in the one-line status bar.
- **Five-Tool Control Panel & Sequential Pipeline**: Toggle Decepticon, REA, CAPA, FLOSS, and YARA and manage collapsible paths in **Control Panel**. Settings persist and apply across **File Triage** and **Watch Folder**, with mid-run cancellation (`Stop`) and per-stage summaries.
- **Folder Audit & Responsive Split Web Export**: `.gitignore` and source/config-only filters, **previous JSON comparison (Diff)**, atomic verified writes, and offline **HTML (Portrait A4 / Landscape A4 / Full-Width, auto-split for large reports) / Markdown / JSON / TXT** export.
- **File Integrity Checking**: Baseline JSON snapshots store path, size, modification time, and SHA-256 plus SHA-512, calculated together in one file pass, to classify files as added, modified, deleted, or unchanged. Supplied hashes auto-detect 64-character SHA-256 and 128-character SHA-512 values; verification also records both current digests. `File Triage`, `Folder Audit`, and `PC · Watch` events are recorded (up to 500) in `logs/hash_check_history.json`; file/folder snapshots can be rechecked from history. `Save` reports include both hashes and verdicts, while workspace copies get a `.integrity.json` companion record. Version 1 and 2 SHA-256-only baselines remain readable. Large-file hashing runs in cancellable background chunks. Keep folder baselines outside the scanned folder in a trusted location; baseline JSON is not digitally signed or authenticated.
- Folder hash baselines save the selected filters and the root `.gitignore` rules at creation, then reuse those saved rules during comparison. As in Folder Audit, `.gitignore` matching is simplified and does not implement all nested or global Git rules; the source/settings filter uses Folder Audit's extension list. Older baselines without filter information compare all files.
- **Optional fast comparison**: Under `Folder Audit → Hash Check → Fast comparison`, the original baseline path is required. All folders are enumerated, but files with matching size and modification time reuse baseline hashes; new or changed files and entries missing hashes or modification time are rehashed. Reused files are explicitly marked **unverified** in the UI and JSON, HTML, Markdown and TXT exports. Matching metadata does not prove file contents are unchanged: use the existing full baseline comparison for security checks and run it periodically. Rechecks started from history perform a full comparison.
- Decepticon's default per-file limit is **64 MiB**. In `Settings · AI`, use the `Decepticon 64 MiB` button to enter a positive MiB limit for a higher-performance PC; the setting is saved. Higher limits can consume substantial memory, slow the PC, or cause analysis to fail. Files over the limit are still hashed and processed by other selected tools, with the analysis marked incomplete. Hashing can be stopped between chunks; Decepticon checks for cancellation between internal stages. The setting also applies to Folder Audit and PC downloads, whose existing per-type 2/15 MiB limits still apply. The CLI uses the default 64 MiB limit.
- Folder Audit reports read errors and the 1,500-file limit as incomplete and does not use incomplete audits as comparison baselines. Folder Watch processes files found while busy in sequence; failed or user-cancelled files need a manual recheck. PC checks cannot be stopped and report port collection failures explicitly.
- **Local LLM Auto-Detection & Language Control**: Auto-discovers installed models via `/v1/models` (Ollama `11434/v1`, `llama-server`, LM Studio), enforces the selected UI language in system and user prompts, and supports CLI exit codes (`--fail-on-secret`, `--fail-on-risk`). The optional `Expert ∞` mode is off by default and removes folder/LLM input limits for expert analysis.
- **4-State Status Classification & Timestamped Reports**: Separates unsupported file formats (`⚪ N/A`) from real execution failures (`🔴 Error`) across `✅ Passed`, `⚪ N/A`, `🟡 Skipped`, and `🔴 Error`, and records `analyzed_at` timestamps across GUI, JSON, Markdown, and HTML reports.
- **Locked File Manager & Non-Executable Quarantine Vault**: Diagnoses file locks via Windows Restart Manager, inspects `Zone.Identifier` origin, blocks protected OS/app paths, isolates files into UUID-named non-executable `.vault` containers (`STVAULT1` masking, SHA-256 verified restore, 30-day expiry cleanup), schedules reboot deletion (`MoveFileExW`), traces persistence/cloud-sync resurrection clues with lightweight background watching, supports hash-only VirusTotal lookup, deobfuscated AI summaries, 1-page `.txt`/`.json` report export, and live 15-language switching.

### Licensing (Free for All Users · Optional HTML Export License)

- **Free for Personal & Enterprise Use:** File triage, folder audit, PC audit, folder watch, hash integrity checks, AI summaries, temporary browser preview (`Web View`), and `JSON` / `Markdown (.md)` / `TXT` exports are **completely free for personal and corporate/enterprise internal use** without a license.
- **Licensed Feature (`Save → HTML Report`):** Only saving permanent offline HTML / split web reports (`.html`) requires an Ed25519 serial key (`STATIC-TRIAGE` / `web-export`), activated via `Actions ▾ → Enterprise Web Export License` or automatically from `licenses\web-export.serial`.

### Hash comparison failures and recovery

- Cancelling before confirmation or before history recording preserves the target, baseline and existing history. A cancellation after history writing starts can leave a committed record; the UI reports that outcome.
- History is read back after writing for verification. On a history write error or lost response, check the operation ID shown in the error against hash history before running a new comparison. History and report exports are separate operations. Do not automatically delete unowned temporary files left by a forced process termination.
- Current versions serialize history writers using an OS lock. Retrying the same operation ID with identical data does not duplicate it; conflicting data is rejected. This applies only to the 500 retained entries and cooperating writers. Do not delete `logs/hash_check_history.json.lock` while the app is running.
- Clear, Save and Actions are disabled during a baseline comparison. Closing the window requests cancellation and waits for the current operation to finish. A folder scan is not an atomic snapshot, and fast-mode hash reuse does not prove content integrity.
- There is no separate database or search index; if UI display or report export fails after history is recorded, check history and save the report separately.

## Directory Layout

```text
Static-Analysis-Tool/
├─ capa-master/
├─ Decepticon-main/
├─ Static_Triage-GUI/
├─ flare-floss-master/
├─ rea-main/
└─ yara-master/
```

Place the GUI and the five repository folders under one parent directory as shown; the GUI auto-detects them there. If the repositories are elsewhere, choose their containing folder under **Repository search folder** in **More Tools**, then click **Find folders**. Search is limited to that selected folder; it does not scan entire drives. The selected location is saved in settings.

CAPA/FLOSS/YARA CLI executables must be prepared separately. Auto-detection checks PATH and common build/virtual-environment locations inside discovered repositories; set the executable path manually if needed. The GUI does not install or download tools. YARA requires `.yar`/`.yara` rule files to scan.

## Auto-Discovery Order

1. **Decepticon Reversing Modules** (`binary.py`, `packer.py`, `strings.py`, `symbols.py`)
   - `DECEPTICON_REVERSING_DIR` environment variable
   - `./Decepticon/packages/decepticon/decepticon/tools/reversing`
   - `./Decepticon-main/packages/decepticon/decepticon/tools/reversing`
   - `../Decepticon/packages/...` and `../Decepticon-main/packages/...`
   - `./reversing`

2. **REA Deep Inspection (`scripts/rea.mjs`, optional)**
   - `REA_ENTRY_PATH` environment variable
   - `./rea/scripts/rea.mjs` / `./rea-main/scripts/rea.mjs`
   - `../rea/scripts/rea.mjs` / `../rea-main/scripts/rea.mjs`

3. **Five analysis repositories**
   - Check the GUI's parent and its own folder for the standard repository names first.
   - For repositories elsewhere, search up to six levels below a folder selected in **More Tools**.
   - Entire drives are not scanned automatically.

## Quick Start

1. Install **Python 3.12+** (no `pip install` needed).
2. Clone the upstream repositories into the subfolders (or run `setup_repos.bat` on Windows):
   ```bash
   git clone --depth 1 https://github.com/BitterSecurity/Decepticon.git Decepticon
   git clone --depth 1 https://github.com/morluto/rea.git rea
   ```
   *(Optional) For REA deep inspection, install Node.js and run `npm install && npm run build` inside `rea/`.*
3. Launch the GUI:
   ```bash
   python triage_gui.py
   ```
   Or double-click `Start_GUI.vbs` / `Static_Triage-GUI.bat` on Windows.

## Local LLM Setup (Optional)

All **static analysis, folder auditing, PC baseline checks, and REA inspection** work without any LLM. Extension tools are available when their CLI executables are configured.
To enable AI triage summaries, choose either option below:

### Option 1 — Ollama (Easiest, Recommended)
1. Install Ollama from https://ollama.com/download.
2. Run a model in your terminal (for example: `ollama run qwen3:8b`).
3. The GUI defaults to `http://127.0.0.1:11434/v1` and `qwen3:8b`, so just click **Check LLM** to connect.

### Option 2 — llama-server / Direct GGUF (Advanced)
- Use [start_llm_example.bat](./start_llm_example.bat) with your `llama-server.exe` and `.gguf` model path (via arguments or `LLAMA_SERVER` / `GGUF_MODEL` environment variables) to serve on the default `http://127.0.0.1:11434/v1` endpoint.

## Docker (Optional — Only for Full Decepticon Stack)

All features of this GUI (static analysis, REA deep inspection, folder/PC audits, folder watch, and local LLM summaries) work **100% without Docker**.
Docker Desktop is only required if you also want to run the full `Decepticon` container stack (`docker-compose.yml`).
- **Official Docker Desktop Download**: https://www.docker.com/products/docker-desktop/
- **No sign-up or login required**: On first launch, click **Continue without signing in** (or **Skip**) to run local containers and pull public images without an account *(anonymous Docker Hub pulls allow up to 100 pulls per 6 hours per IP; free for personal, open-source, and small-business use)*.

## License & Disclaimer

- **This GUI & Wrapper**: Distributed under **CC BY-NC-SA 4.0** ([LICENSE](./LICENSE)).
- **Free Core Usage (Personal & Commercial Internal Use):** All inspection, hashing, preview (`Web View`), and `JSON`/`Markdown`/`TXT` export features are free in personal, academic, and enterprise environments. The project owner grants a limited exception to the CC BY-NC-SA commercial-use restriction for internal business and corporate use of the unmodified core features.
- **Restricted / Licensed Scope:** Permanent offline HTML report export (`Save → HTML Report`), commercial resale, and proprietary redistribution require a separate license (`Ed25519` serial activation where applicable).
- **Integrated 5 open-source tools** (external integration without bundling; each keeps its own upstream license):
  - **Decepticon**: Apache License 2.0
  - **REA (`rea-agents`)**: MIT License
  - **FLARE CAPA**: Apache License 2.0
  - **FLARE FLOSS**: Apache License 2.0
  - **YARA**: BSD-3-Clause License
- See [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) for full copyright notices and attribution.
- **Disclaimer**: This tool and all analysis outputs/guidance are provided **"AS IS"** as advisory static indicators only. Final decisions and responsibility for executing, deleting, blocking, or distributing files rest solely with the user.
