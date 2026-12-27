#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$Config = (Join-Path $PSScriptRoot '..\warden.config.yaml'),
    [ValidateRange(0,65535)]
    [int]$Port,
    [switch]$UseSystemProxy
)
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'This launcher requires Windows.' }
$file = Get-Item -LiteralPath $Config -Force
if ($file -isnot [System.IO.FileInfo]) { throw 'Expected a Warden configuration file.' }
$nodeArgs = @('--config', $file.FullName)
if ($PSBoundParameters.ContainsKey('Port')) { $nodeArgs += @('--port', "$Port") }
if ($UseSystemProxy) { $nodeArgs += '--use-system-proxy' }

# Match the checkout launcher. Never run the Microsoft Store execution alias.
$root = Split-Path -Parent $PSScriptRoot
$candidates = @()
if ($env:WARDEN_PYTHON) {
    $candidates += $env:WARDEN_PYTHON
} else {
    if ($env:VIRTUAL_ENV) { $candidates += Join-Path $env:VIRTUAL_ENV 'Scripts\python.exe' }
    $candidates += Join-Path $root '.venv\Scripts\python.exe'
    $candidates += Get-Command python.exe -All -CommandType Application -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -notlike '*\WindowsApps\*' } | ForEach-Object { $_.Source }
    if ($env:LOCALAPPDATA) {
        $candidates += Get-ChildItem -Path "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe" -File -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | ForEach-Object { $_.FullName }
    }
    $candidates += Get-Command py.exe -All -CommandType Application -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -notlike '*\WindowsApps\*' } | ForEach-Object { $_.Source }
}
foreach ($exe in ($candidates | Select-Object -Unique)) {
    if (!$exe -or !(Test-Path -LiteralPath $exe -PathType Leaf)) { continue }
    $flags = @()
    if ([System.IO.Path]::GetFileName($exe) -eq 'py.exe') { $flags = @('-3') }
    & $exe @flags -I -S -B -c 'import sys; sys.exit(int(sys.version_info < (3, 12)))' 2>$null
    if ($LASTEXITCODE -ne 0) { continue }
    & $exe @flags -I -S -B -X utf8 (Join-Path $PSScriptRoot 'windows_node.py') @nodeArgs
    exit $LASTEXITCODE
}
[Console]::Error.WriteLine('Warden requires Python 3.12 or newer. Set WARDEN_PYTHON to the full path of python.exe.')
exit 2
