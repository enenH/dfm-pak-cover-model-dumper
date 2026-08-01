$ErrorActionPreference = "Stop"
if (Test-Path Variable:PSNativeCommandUseErrorActionPreference) {
    $PSNativeCommandUseErrorActionPreference = $false
}

$RepositoryRoot = [System.IO.Path]::GetFullPath($PSScriptRoot)
$RepakRoot = Join-Path $RepositoryRoot "vendor\repak"
$RepakManifest = Join-Path $RepakRoot "Cargo.toml"

function Resolve-PythonCommand {
    $python = Get-Command -Name "python" -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($null -ne $python) {
        return [pscustomobject]@{
            Executable = $python.Source
            Prefix = @()
        }
    }

    $launcher = Get-Command -Name "py" -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($null -ne $launcher) {
        return [pscustomobject]@{
            Executable = $launcher.Source
            Prefix = @("-3.11")
        }
    }

    throw "Python was not found. Install Python 3.11 or newer and add python.exe (or py.exe) to PATH."
}

$pythonCommand = Resolve-PythonCommand
$pythonExecutable = [string]$pythonCommand.Executable
$pythonPrefix = @($pythonCommand.Prefix)

& $pythonExecutable @pythonPrefix -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)"
if ($LASTEXITCODE -ne 0) {
    $pythonVersion = & $pythonExecutable @pythonPrefix --version 2>&1
    throw "Python 3.11 or newer is required. Found: $pythonVersion"
}

$cargo = Get-Command -Name "cargo" -CommandType Application -ErrorAction SilentlyContinue |
    Select-Object -First 1
if ($null -eq $cargo) {
    throw "Cargo was not found. Install a Rust toolchain with Cargo, then rerun bootstrap.ps1."
}
if (-not (Test-Path -LiteralPath $RepakManifest -PathType Leaf)) {
    throw "Bundled repak workspace is incomplete: $RepakManifest is missing. Re-clone the repository with all tracked files."
}

Push-Location $RepakRoot
try {
    $toolchainProbe = & $cargo.Source "+1.88.0" --version 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw @"
Rust toolchain 1.88.0 is not available through Cargo's +toolchain syntax.
No toolchain was installed automatically.

If Cargo is managed by rustup, install it explicitly and rerun this script:
  rustup toolchain install 1.88.0

If Cargo is not managed by rustup, build with a compatible toolchain manually:
  cd "$RepakRoot"
  cargo build --release -p repak_cli

Cargo output:
$($toolchainProbe -join [Environment]::NewLine)
"@
    }

    & $cargo.Source "+1.88.0" build --release -p repak_cli
    if ($LASTEXITCODE -ne 0) {
        throw "Bundled repak build failed with exit code $LASTEXITCODE."
    }
}
finally {
    Pop-Location
}

& (Join-Path $RepositoryRoot "dfm-cover-dump.ps1") --help
if ($LASTEXITCODE -ne 0) {
    throw "The bundled CLI help check failed with exit code $LASTEXITCODE."
}

Write-Host "Bootstrap complete. Run .\dfm-cover-dump.ps1 doctor to inspect the bundled tools."
