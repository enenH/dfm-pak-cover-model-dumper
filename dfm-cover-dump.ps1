$ErrorActionPreference = "Stop"
if (Test-Path Variable:PSNativeCommandUseErrorActionPreference) {
    $PSNativeCommandUseErrorActionPreference = $false
}

$ForwardedArguments = @($args)
$RepositoryRoot = [System.IO.Path]::GetFullPath($PSScriptRoot)
$SourceRoot = Join-Path $RepositoryRoot "src"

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
$hadPythonPath = Test-Path Env:PYTHONPATH
$previousPythonPath = $env:PYTHONPATH

try {
    if ([string]::IsNullOrWhiteSpace($previousPythonPath)) {
        $env:PYTHONPATH = $SourceRoot
    }
    else {
        $env:PYTHONPATH = $SourceRoot + [System.IO.Path]::PathSeparator + $previousPythonPath
    }

    & $pythonExecutable @pythonPrefix -m dfm_cover_dump @ForwardedArguments
    $exitCode = $LASTEXITCODE
}
finally {
    if ($hadPythonPath) {
        $env:PYTHONPATH = $previousPythonPath
    }
    else {
        Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
    }
}

exit $exitCode
