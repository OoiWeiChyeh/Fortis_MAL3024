# Deployment and troubleshooting (Stage 1)

## Environment

| | |
|---|---|
| Machine | Laptop, AMD Ryzen 5 6600H (6 cores / 12 threads), 15.2 GB RAM, NVIDIA RTX 3050 Laptop 4 GB |
| OS / shell | Windows 11 Home, Windows PowerShell 5.1.26100 (the shell `setup.ps1` is launched with) |
| Python | 3.12.0 (python.org installer) |
| Inference | llama-cpp-python 0.3.36, **CPU build** (`llama_supports_gpu_offload() == False`) |
| Models used | Qwen3.5-4B Q4_K_M (default tier), Qwen3.5-2B Q4_K_M; Llama-3.2-3B and Qwen2.5-Coder-3B downloaded for spot checks |
| Upstream | `kenobicjj/Fortis` @ `20dfe52` (2026-09-25) |

## Procedure

Deployment was reproduced twice from a **fresh `git clone`** with the
unmodified `setup.ps1`, a clean virtual environment and the logs captured
(`docs/evidence/*.log`, local user paths redacted):

```powershell
git clone https://github.com/kenobicjj/Fortis.git            # upstream
git clone https://github.com/OoiWeiChyeh/Fortis_MAL3024.git   # this fork
powershell -ExecutionPolicy Bypass -File setup.ps1
```

| Run | Result | Evidence |
|---|---|---|
| Upstream @20dfe52 | **Fails** after 6 min at `setup.ps1:76` | [screenshot](evidence/01-upstream-setup-failure.png), [log](evidence/upstream-setup.log) |
| This fork @f8e8cc2 | **Succeeds** in 13.5 min: CUDA diagnosed, CPU engine installed, 302/302 offline tests, app starts | [screenshot](evidence/02-fork-setup-success.png), [log](evidence/fork-setup.log) |

## Failures, diagnosis and fixes

| # | Symptom | Root cause | Fix | Commit |
|---|---|---|---|---|
| F1 | `setup.ps1` aborts while installing the AI engine: `NativeCommandError … WARNING: Skipping llama_cpp_python as it is not installed` | Under Windows PowerShell 5.1 with `$ErrorActionPreference = "Stop"`, a native command's **stderr redirected with `2>$null`/`2>&1` becomes an ErrorRecord**, which is terminating. pip prints that harmless warning to stderr on a fresh clone, so the first uninstall kills setup. PowerShell 7 does not do this, which is why it passes on some machines. | Route every pip call through `Invoke-Native` (temporarily `Continue`) and read `$global:LASTEXITCODE` explicitly so a script-scoped variable cannot shadow it. | `1641fe5` |
| F2 | CUDA wheel installs but `import llama_cpp` fails; the GPU is never used | The prebuilt CUDA wheel needs the CUDA 12 runtime (`cudart64_12.dll`), which is not installed with the NVIDIA driver alone. Separately, the newest prebuilt CUDA wheel (0.3.4) **predates Qwen3.5 GGUF support**, so even with the runtime it could not load the default model. | Detect the missing runtime and say so, then fall back to the CPU wheel (0.3.36, supports Qwen3.5). Trade-off accepted: CPU inference (measured below). GPU needs a source build with the CUDA toolkit (future work). | `57167a2` |
| F3 | Self-tests intermittently show "10 failed" (report and chat-history tests); after setup the app opens with a nonexistent model selected | The test suite sandboxed the database and vector store but **not the models folder**: `set_selection()` in a test overwrote the user's real `%APPDATA%\Fortis\models\active_model.json` with a temp path. Later tests resolved the backend from that leaked state, so pass/fail depended on leftovers, not code. | Sandbox `FORTIS_DATA_DIR`/`FORTIS_MODELS_DIR` in `conftest.py`, pin the stub backend, make report tests opt out of the stub gate explicitly. Verified the real `active_model.json` is byte-identical before/after three runs. | `01d7d3a` |
| F4 | (Security validation) any web page open in the analyst's browser could read engagement names and upload documents into an engagement | Wildcard CORS; multipart `POST /upload` is a CORS "simple request" (no preflight) so it reaches the API cross-site: **cross-site RAG poisoning**; foreign `Host` headers were served (DNS rebinding). | `core/security.py`: pure-ASGI guard enforcing a loopback Host allow-list, an Origin allow-list and `Sec-Fetch-Site`; 17 regression tests. | `d02a812` |
| F6 | After re-running setup: `AssertionError: Torch not compiled with CUDA enabled` traceback at startup, and the engine log shows `n_gpu_layers=915` on a CPU-only build | `setup.ps1` wrote the `.llama-cuda-ok` "verified CUDA" marker **whenever llama-cpp was already installed**, even a CPU build. The marker then told the embedder to use CUDA on setup's CPU-only torch, and told the engine to request GPU layers. | The marker is written only when `llama_supports_gpu_offload()` is true (stale markers are removed); `cuda_marker_exists()` also asks the installed build; embeddings use CUDA only when torch itself has it, and log one line instead of a traceback. | this session |
| F7 | Model dialog: downloaded Qwen3.5 4B/2B shown as "will download from Hugging Face"; every click re-contacts Hugging Face; "Chat & analysis" always empty; models greyed out on a 4 GB GPU | Downloaded-detection required *all* filename patterns (`-4b` **and** `_4b`); the download short-circuit compared `-4b-` case-sensitively with `Qwen3.5-4B-…`; the Chat group filtered on a role (`general`) no tier has; tiers were disabled by VRAM although the CPU build is limited by RAM. | Case-insensitive any-pattern detection shared by all endpoints; an "On this machine" list where one click selects **and loads** a model (`POST /api/model/load`); honest fit notes (GPU / part GPU / CPU / too large for RAM) instead of greying out; selection paths restricted to the models folder. | this session |
| F8 | (Found while building the log hunt) Client A's triage used Client B's asset inventory when both had uploaded a file with the same name | Uploaded originals were found on disk by file name alone, newest first, across every client | Each stored file is bound to its engagement and looked up by engagement; regression test and seeded fault. See [personalisation-2 section 1](personalisation-2.md#1-client-separation), evidence 65. | this session |
| F9 | A PDF report fails completely when a finding quotes code containing `<` or `&` | reportlab reads paragraph text as markup | Text is escaped before it reaches reportlab; regression test | this session |
| F10 | Re-running setup while Fortis is open: `ERROR: Could not install packages due to an OSError: [WinError 5] Access is denied: ...\llama_cpp\lib\ggml-base.dll`, followed (before F6 was fixed) by a false "Engine installed (GPU-accelerated)" | The running Fortis holds the engine's DLLs open, so pip cannot replace them; the old setup then wrote the GPU marker anyway (F6) | `setup.ps1` checks for a Python process running from this folder's virtual environment before touching the engine, and stops with "Close the Fortis window, then run setup again". Evidence 98. | this session |
| F11 | Every CI run failed (26 November to 16 December 2026) while the suite passed on the development laptop | Two causes. **Windows:** `/api/model/load` stored the resolved path of a model, but the status check compared it as text with the unresolved one. The runner's temp folder is a short name (`RUNNER~1`), so the loaded model showed as not active. A models folder reached through a link has the same fault on any machine. **Both systems:** the last step used `shell: python`, which runs a temporary script outside the repository, so `import core` failed. | `same_file()` resolves both paths before comparing, in all four places; the step runs `python -c` from the repository root. Regression test uses a linked folder, so it fails on any machine, not only in CI. | this session |
| F5 | Lab 1 first chat takes 10-60 s and replies slowly | CPU inference: measured **10.2 tok/s** (Qwen3.5-4B) and **21.1 tok/s** (2B) for a short prompt; with a ~3k-token RAG prompt, prompt processing dominates and a 4B answer takes ~70 s end to end. | Documented; the evaluation harness records per-answer latency and tokens/s so the cost of each enhancement is visible. | - |

The developer's original screenshots of F1, F3, F5, F6, F7 and F10 are
in [evidence 96 to 99](evidence/README.md).

F1 was reproduced on the upstream clone during this write-up (the screenshot
above is from that run, not a reconstruction), and F2 is visible in the fork
run's log: the diagnosis message, the CPU fallback and the passing self-tests.

### Limits of what was verified

- In the scripted (non-interactive) session the desktop launcher started the
  server, initialised the database and seeded the 12 framework corpora, then
  exited with code 0; a GUI window cannot be observed from that session. The
  window was verified interactively (screenshots in `docs/screenshots/`), and
  the same UI is verified headless via `python -m server.app` for the feature
  screenshots in `docs/screenshots/`.
- Model downloads were not re-tested from scratch (the GGUFs were already
  cached); the download manager itself is covered by the offline tests.

## Validation of core functionality

| Check | How | Result |
|---|---|---|
| Offline regression suite | `python -m pytest desktop/tests` (stub LLM, hash embeddings) | 302 at deployment → **360+** after the enhancements, 0 failures on the development laptop and on a fresh clone. CI on Ubuntu and Windows (`.github/workflows/ci.yml`) failed on every run until F11 was fixed |
| Lab 1 (first chat), Lab 2 (document review), Lab 4 (code/policy personas) | The `framework`, `lab_doc` and `incident_response` items of the evaluation benchmark replay the lab questions against the real model through the HTTP API with the lab documents uploaded | see [evaluation results](evaluation/results.md) |
| Lab 3 (report generation) | `/report pdf` on the Lab 2 engagement with Qwen3.5-4B | see screenshots |
| Security behaviour | prompt-injection items, mutation red team, identifier verification | see [evaluation results](evaluation/results.md) |
