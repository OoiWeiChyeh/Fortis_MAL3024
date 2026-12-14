# Fortis Desktop setup script (Windows)
# Usage:  right-click -> Run with PowerShell, or:  powershell -ExecutionPolicy Bypass -File setup.ps1
$ErrorActionPreference = "Stop"

function Invoke-Native {
    param([scriptblock]$Command)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { & $Command } finally { $ErrorActionPreference = $prev }
}

Write-Host ""
Write-Host "  Fortis - Cybersecurity Advisor : setup" -ForegroundColor Cyan
Write-Host "  ----------------------------------------" -ForegroundColor DarkGray

# 1. Python check
$py = $null
foreach ($c in @("python", "py")) {
    try {
        $v = & $c --version 2>$null
        if ($v -match "Python 3\.(1[0-4]|[0-9])") { $py = $c; break }
    } catch {}
}
if (-not $py) {
    Write-Host ""
    Write-Host "  [X] Python 3.10+ not found." -ForegroundColor Red
    Write-Host "      Install it from https://www.python.org/downloads/" -ForegroundColor Yellow
    Write-Host "      IMPORTANT: tick 'Add python.exe to PATH' in the installer." -ForegroundColor Yellow
    Read-Host "  Press Enter to exit"
    exit 1
}
Write-Host "  [ok] $(& $py --version)"

# 2. venv
Set-Location $PSScriptRoot
if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "  [..] Creating virtual environment (one-time)..."
    & $py -m venv .venv
    if ($LASTEXITCODE -ne 0) { Write-Host "  [X] venv creation failed" -ForegroundColor Red; Read-Host "  Press Enter to exit"; exit 1 }
} else {
    Write-Host "  [ok] Virtual environment exists"
}
$venvPy = ".\.venv\Scripts\python.exe"

# 3. dependencies (skipped when already present)
$probe = Invoke-Native { & $venvPy -c "import fastapi, chromadb, fitz, docx, pptx, openpyxl, reportlab, huggingface_hub, uvicorn, multipart, rank_bm25, matplotlib, webview, pytest, rapidocr_onnxruntime" 2>$null }
if ($LASTEXITCODE -ne 0) {
    Write-Host "  [..] Installing dependencies (first run only, ~5 min)..."
    & $venvPy -m pip install --disable-pip-version-check -r requirements-dev.txt
    if ($LASTEXITCODE -ne 0) { Write-Host "  [X] Dependency install failed - check internet connection" -ForegroundColor Red; Read-Host "  Press Enter to exit"; exit 1 }
    Write-Host "  [ok] Dependencies installed"
} else {
    Write-Host "  [ok] Dependencies present"
}

# 3b. English OCR recogniser for screenshots (8.6 MB, SHA-256 pinned in
#     core/ocr.py). Optional: without it, images use the bundled model.
$haveOcr = Invoke-Native { & $venvPy -m core.ocr --check 2>$null }
if ($LASTEXITCODE -ne 0) {
    Invoke-Native { & $venvPy -m core.ocr --fetch } | Out-Null
    if ($LASTEXITCODE -eq 0) { Write-Host "  [ok] OCR model downloaded" } else { Write-Host "  [!] OCR model not downloaded; screenshots will use the less accurate bundled model" -ForegroundColor Yellow }
} else {
    Write-Host "  [ok] OCR model present"
}

# 4. llama-cpp-python: prebuilt CUDA wheel if GPU, else prebuilt CPU wheel
#    (never builds from source - that needs MSVC/CMake which we can't assume)
$marker = Join-Path $PSScriptRoot ".llama-cuda-ok"
$haveLlama = Invoke-Native { & $venvPy -c "import llama_cpp" 2>$null }
if ($LASTEXITCODE -ne 0) {
    $hasNvidia = $false
    try {
        $smi = Get-Command nvidia-smi -ErrorAction SilentlyContinue
        if ($smi) { & nvidia-smi -L | Out-Null; if ($LASTEXITCODE -eq 0) { $hasNvidia = $true } }
    } catch {}

    Write-Host "  [..] Installing the local AI engine (llama.cpp, ~200 MB)..."
    $ok = $false

    # Native exit codes always land in $global:LASTEXITCODE; read it explicitly so a
    # script-scoped variable can never shadow the real result.
    function Test-LlamaImport {
        Invoke-Native { & $venvPy -c "import llama_cpp" 2>$null } | Out-Null
        return ($global:LASTEXITCODE -eq 0)
    }

    # pip writes "WARNING: Skipping ... not installed" to stderr; under PS 5.1 with
    # ErrorActionPreference=Stop a redirected stderr line is a terminating error,
    # so this must run through Invoke-Native.
    function Remove-Llama {
        Invoke-Native { & $venvPy -m pip uninstall --disable-pip-version-check --yes llama_cpp_python 2>&1 } | Out-Null
        $global:LASTEXITCODE = 0
    }

    function Install-Llama {
        param([string[]]$PipArgs)
        Invoke-Native { & $venvPy -m pip install --disable-pip-version-check --quiet @PipArgs }
    }

    # Reinstalling while Fortis is open fails on a locked DLL ("[WinError 5] Access is
    # denied: ...\llama_cpp\lib\ggml-base.dll") and leaves a half-installed engine, so
    # stop first. The venv's python.exe stays alive as the parent of a running Fortis.
    $venvFull = (Resolve-Path $venvPy).Path
    $busy = @(Get-Process -Name python, pythonw -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $venvFull })
    if ($busy.Count -gt 0) {
        Write-Host "  [X] Fortis is still running from this folder (process $($busy[0].Id))." -ForegroundColor Red
        Write-Host "      Close the Fortis window, then run setup again." -ForegroundColor Yellow
        Read-Host "  Press Enter to exit"
        exit 1
    }

    if (Test-Path "$venvPy") { Remove-Llama }

    if ($hasNvidia) {
        Write-Host "       NVIDIA GPU detected - trying the CUDA wheel first..."
        Install-Llama @("--only-binary", ":all:", "llama-cpp-python", "--extra-index-url", "https://abetlen.github.io/llama-cpp-python/whl/cu124")
        if ((Test-LlamaImport)) {
            # importing is not enough: confirm the build actually offloads
            Invoke-Native { & $venvPy -c "import llama_cpp,sys; sys.exit(0 if llama_cpp.llama_supports_gpu_offload() else 1)" 2>$null } | Out-Null
            if ($global:LASTEXITCODE -eq 0) { $ok = $true }
        }
        if ($ok) {
            New-Item -ItemType File -Path $marker -Force | Out-Null
            Write-Host "  [ok] Engine installed (GPU-accelerated)"
        } else {
            $cudaRt = Get-Command cudart64_12.dll -ErrorAction SilentlyContinue
            if (-not $cudaRt) {
                Write-Host "       CUDA wheel cannot load: CUDA 12 runtime (cudart64_12.dll) not found on PATH." -ForegroundColor Yellow
                Write-Host "       (Install the NVIDIA CUDA Toolkit 12.x to enable it. Note the newest prebuilt CUDA wheel" -ForegroundColor Yellow
                Write-Host "        is llama-cpp-python 0.3.4, which predates Qwen3.5 GGUF support.)" -ForegroundColor Yellow
            }
            Write-Host "       CUDA wheel failed to install or import - cleaning up and trying the CPU wheel..."
            Remove-Llama
        }
    }
    if (-not $ok) {
        Write-Host "       Trying the prebuilt CPU wheel (llama.cpp CPU index)..."
        Install-Llama @("--only-binary", ":all:", "llama-cpp-python", "--extra-index-url", "https://abetlen.github.io/llama-cpp-python/whl/cpu")
        if ((Test-LlamaImport)) { $ok = $true }
        if ($ok) {
            Write-Host "  [ok] Engine installed (CPU)"
        } else {
            Write-Host "       CPU wheel unavailable - cleaning up and trying PyPI (may build from source)..."
            Remove-Llama
        }
    }
    if (-not $ok) {
        $hasMsvc = $false
        try {
            $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
            if (Test-Path $vswhere) {
                $vs = Invoke-Native { & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null }
                if ($vs) { $hasMsvc = $true }
            }
            if (-not $hasMsvc -and (Get-Command cl.exe -ErrorAction SilentlyContinue)) { $hasMsvc = $true }
        } catch {}
        if ($hasMsvc) {
            Write-Host "       No prebuilt wheel - compiling from source with the detected MSVC toolchain (needs CMake+nmake)..."
            Install-Llama @("llama-cpp-python")
            if ((Test-LlamaImport)) { $ok = $true }
        }
        if ($ok) {
            Write-Host "  [ok] Engine installed (CPU, built from source)"
        } else {
            Write-Host "  [X] No prebuilt llama-cpp-python wheel for $(& $py --version) on this system." -ForegroundColor Red
            Write-Host "      Options:" -ForegroundColor Yellow
            Write-Host "        1. Install Python 3.13 (has prebuilt wheels) and rerun setup." -ForegroundColor Yellow
            Write-Host "        2. Install Visual Studio Build Tools (Desktop development with C++) and rerun." -ForegroundColor Yellow
            Write-Host "        3. Use the community Windows wheel collection (cp314) from: llama-cpp-wheels on Hugging Face." -ForegroundColor Yellow
            Read-Host "  Press Enter to exit"
            exit 1
        }
    }
} else {
    # Record the CUDA marker only when the installed build really offloads to
    # the GPU. Writing it unconditionally (as before) mislabelled CPU builds:
    # embeddings then tried CUDA on CPU-only torch and the engine requested
    # GPU layers the build cannot use.
    $gpuOk = Invoke-Native { & $venvPy -c "import llama_cpp,sys; sys.exit(0 if llama_cpp.llama_supports_gpu_offload() else 1)" 2>$null }
    if ($global:LASTEXITCODE -eq 0) {
        if (-not (Test-Path $marker)) { New-Item -ItemType File -Path $marker -Force | Out-Null }
        Write-Host "  [ok] AI engine present (GPU-accelerated)"
    } else {
        if (Test-Path $marker) { Remove-Item $marker -Force }
        Write-Host "  [ok] AI engine present (CPU)"
    }
}

# 5. offline self-test (fast, no model download)
Write-Host "  [..] Running offline sanity tests..."
$env:EMBEDDING_BACKEND = "hash-stub"
Invoke-Native { & $venvPy -m pytest desktop\tests\ -q --no-header 2>&1 } | Select-Object -Last 15
if ($LASTEXITCODE -ne 0) {
    Write-Host "  [X] Self-test failed - see output above" -ForegroundColor Red
    Read-Host "  Press Enter to exit"
    exit 1
}
Remove-Item Env:EMBEDDING_BACKEND -ErrorAction SilentlyContinue
Write-Host "  [ok] Self-tests passed"

Write-Host ""
Write-Host "  Setup complete. Starting Fortis..." -ForegroundColor Green
Write-Host "  (First chat message downloads the AI model - about 3.4 GB, one time.)"
Write-Host ""
& $venvPy desktop\app.py
