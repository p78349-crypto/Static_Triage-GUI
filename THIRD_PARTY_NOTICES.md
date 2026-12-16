# Third-Party Notices

This project integrates with (without bundling) the following open-source repositories:

1. **Decepticon** (`https://github.com/BitterSecurity/Decepticon`)
   - License: Apache License 2.0
   - Used for pure-Python static reversing helper modules (`binary.py`, `packer.py`, `strings.py`, `symbols.py`).

2. **REA (`rea-agents`)** (`https://github.com/morluto/rea`)
   - Copyright (c) 2026 morluto
   - License: MIT License
   - Optionally invoked via `scripts/rea.mjs` for deep static inspection.

3. **FLARE CAPA** (`https://github.com/mandiant/capa`)
   - License: Apache License 2.0
   - Optionally invoked via CLI (`--json`) for capability detection.

4. **FLARE FLOSS** (`https://github.com/mandiant/flare-floss`)
   - License: Apache License 2.0
   - Optionally invoked via CLI (`--json`) for obfuscated/stack/decoded string extraction.

5. **YARA** (`https://github.com/VirusTotal/yara`)
   - Copyright (c) 2007-2016. The YARA Authors. All Rights Reserved.
   - License: BSD-3-Clause License (`COPYING` in the upstream YARA repository)
   - Optionally invoked via CLI against user-provided `.yar`/`.yara` rule folders.
   - Neither the names of the copyright holders nor contributors of these upstream projects may be used to endorse or promote derived products without specific prior written permission.

## Disclaimer / Warranty Notice
All integrated tools and this GUI wrapper are provided **"AS IS"** without warranty of any kind. Analysis outputs are advisory static indicators only; final decisions and responsibility for executing, quarantining, deleting, or distributing files rest solely with the user.
