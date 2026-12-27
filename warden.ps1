#requires -Version 5.1
# Run from a trusted checkout or the extracted source package. No installation is performed.
$ErrorActionPreference = 'Stop'
$wardenArgs = $args
$interpreters = @()
if ($env:WARDEN_PYTHON) {
    $interpreters += $env:WARDEN_PYTHON
} else {
    if ($env:VIRTUAL_ENV) {
        $interpreters += Join-Path $env:VIRTUAL_ENV 'Scripts\python.exe'
    }
    $interpreters += Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
    $interpreters += Get-Command python.exe -All -CommandType Application -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -notlike '*\WindowsApps\*' } |
        ForEach-Object { $_.Source }
    if ($env:LOCALAPPDATA) {
        $interpreters += Get-ChildItem -Path "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe" -File -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | ForEach-Object { $_.FullName }
    }
    $interpreters += Get-Command py.exe -All -CommandType Application -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -notlike '*\WindowsApps\*' } |
        ForEach-Object { $_.Source }
}
$python = $null
$flags = @()
foreach ($candidate in ($interpreters | Select-Object -Unique)) {
    if (!$candidate -or !(Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
    $flags = @()
    if ([System.IO.Path]::GetFileName($candidate) -eq 'py.exe') { $flags = @('-3') }
    & $candidate @flags -I -B -c 'import sys; sys.exit(int(sys.version_info < (3, 12)))' 2>$null
    if ($LASTEXITCODE -eq 0) {
        $python = $candidate
        break
    }
}
if (!$python) {
    [Console]::Error.WriteLine('Warden requires Python 3.12 or newer. Set WARDEN_PYTHON to the full path of python.exe.')
    exit 2
}
Push-Location -LiteralPath $PSScriptRoot
try {
    if ($wardenArgs.Count -eq 1 -and $wardenArgs[0] -eq 'verify-package') {
        & $python @flags -B -X utf8 scripts/build_release.py --verify-tree
    } elseif ($wardenArgs.Count -eq 1 -and $wardenArgs[0] -eq 'test') {
        & $python @flags -B -X utf8 -m unittest discover -s tests -v
    } else {
        & $python @flags -B -X utf8 -m warden @wardenArgs
    }
    $wardenExitCode = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $wardenExitCode
