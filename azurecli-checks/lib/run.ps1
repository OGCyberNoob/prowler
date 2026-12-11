# Launcher used by the runner for PowerShell checks:
#     pwsh -NoProfile -NonInteractive -File lib/run.ps1 <check_script.ps1>
# Runs the check and turns an uncaught error into "ERROR: <message>" on stderr
# and exit code 1, so the check is reported as ERROR (findings already emitted
# are kept). Run a check by hand the same way to debug it.
param([Parameter(Mandatory)][string]$Script)

if (-not $env:AZCC_LIB) { $env:AZCC_LIB = $PSScriptRoot }
try {
    & $Script
    exit 0
} catch {
    $pos = $_.InvocationInfo.PositionMessage -split "`n" | Select-Object -First 1
    [Console]::Error.WriteLine("ERROR: $($_.Exception.Message)")
    if ($pos) { [Console]::Error.WriteLine("  at $pos") }
    exit 1
}
