# Decepticon + REA Triage GUI v0.2

[한국어 (Korean)](./README.ko.md) · **Powered by [Decepticon](https://github.com/BitterSecurity/Decepticon) + [REA](https://github.com/morluto/rea)**

A lightweight pure **Python 3.12 + Tkinter** GUI for local static binary/script triage, folder auditing, PC baseline checks, and optional local OpenAI-compatible LLM summarization.
Requires **zero third-party Python packages** and automatically discovers upstream `Decepticon` and `REA` repositories placed in local subfolders (`Decepticon/`, `rea/`) or sibling directories.

![Decepticon + REA Triage GUI](./assets/screenshot.png)

## Key Features

- **Functional Ribbon UI**: `File Triage`, `Folder Audit`, `PC · Watch`, and `Settings · AI` tabs with **15 languages**, **5 themes**, **8px rounded buttons**, `F11` full screen, windowless `Start_GUI.vbs`, and daily `logs/`.
- **Folder Audit & Diff**: `.gitignore` and source/config-only filters, **previous JSON comparison (Diff)**, and offline **HTML / Markdown / JSON** report export.
- **Local LLM Auto-Detection**: Auto-discovers installed models via `/v1/models` (Ollama `11434/v1`, `llama-server`, LM Studio) plus CLI exit codes (`--fail-on-secret`, `--fail-on-risk`).

## Directory Layout

```text
Decepticon-Triage-GUI/
├─ triage_gui.py              # Tkinter GUI (1024x768 compatible, 8px rounded UI)
├─ local_triage.py            # Static/folder/PC/LLM engine with auto-discovery
├─ theme.py / i18n.py         # 5 themes, 15 languages, settings.json persistence
├─ Decepticon_보조분석_GUI.bat / Start_GUI.vbs
├─ setup_repos.bat            # Helper script to clone Decepticon & REA
├─ start_llm_example.bat      # Example llama-server GGUF launcher
├─ Decepticon/                # Cloned upstream repo (BitterSecurity/Decepticon)
└─ rea/                       # Cloned upstream repo (morluto/rea, optional)
```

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
   Or double-click `Start_GUI.vbs` / `Decepticon_보조분석_GUI.bat` on Windows.

## Local LLM Setup (Optional)

All **static analysis, folder auditing, PC baseline checks, and REA inspection** work without any LLM.
To enable AI triage summaries, choose either option below:

### Option 1 — Ollama (Easiest, Recommended)
1. Install Ollama from https://ollama.com/download.
2. Run a model in your terminal (for example: `ollama run qwen3:8b`).
3. The GUI defaults to `http://127.0.0.1:11434/v1` and `qwen3:8b`, so just click **LLM 확인** to connect.

### Option 2 — llama-server / Direct GGUF (Advanced)
- Use [start_llm_example.bat](./start_llm_example.bat) with your `llama-server.exe` and `.gguf` model path (via arguments or `LLAMA_SERVER` / `GGUF_MODEL` environment variables) to serve on the default `http://127.0.0.1:11434/v1` endpoint.

## Docker (Optional — Only for Full Decepticon Stack)

All features of this GUI (static analysis, REA deep inspection, folder/PC audits, folder watch, and local LLM summaries) work **100% without Docker**.
Docker Desktop is only required if you also want to run the full `Decepticon` container stack (`docker-compose.yml`).
- **Official Docker Desktop Download**: https://www.docker.com/products/docker-desktop/
- **No sign-up or login required**: On first launch, click **Continue without signing in** (or **Skip**) to run local containers and pull public images without an account *(anonymous Docker Hub pulls allow up to 100 pulls per 6 hours per IP; free for personal, open-source, and small-business use)*.

## License

- Distributed under the Apache License 2.0 ([LICENSE](./LICENSE)).
- See [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) for upstream project attributions.
