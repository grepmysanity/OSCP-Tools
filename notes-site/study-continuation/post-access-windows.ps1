# CC0 supplied, unexecuted Windows procedure. Only the caller's process/root.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$TeachingRoot)
$ErrorActionPreference = 'Stop'
$taskRoot = (Resolve-Path -LiteralPath $TeachingRoot).ProviderPath
if (-not (Test-Path -LiteralPath $taskRoot -PathType Container)) { throw 'Use an existing owned teaching directory.' }
$taskRows = [ordered]@{
    evidence_kind = 'Actual Windows collector result only when this script is executed'
    collected_utc = [DateTime]::UtcNow.ToString('o')
    host = $env:COMPUTERNAME
    powershell = $PSVersionTable.PSVersion.ToString()
    process_id = $PID
    root = $taskRoot
    checks = @()
}
function Add-TaskCheck([string]$Name,[scriptblock]$Action) {
    try { $taskValue = & $Action; $taskRows.checks += [ordered]@{name=$Name;status='observed';value=$taskValue} }
    catch { $taskRows.checks += [ordered]@{name=$Name;status='error';error=$_.Exception.Message} }
}
Add-TaskCheck 'os-build' { Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture }
Add-TaskCheck 'current-process' { Get-CimInstance Win32_Process -Filter ('ProcessId=' + $PID) | Select-Object ProcessId,ParentProcessId,CreationDate,ExecutablePath }
Add-TaskCheck 'current-identity' { [System.Security.Principal.WindowsIdentity]::GetCurrent().Name }
Add-TaskCheck 'current-token-report' { $taskReport = & whoami.exe /all 2>&1; if ($LASTEXITCODE -ne 0) { throw ('whoami exit ' + $LASTEXITCODE) }; $taskReport -join "`n" }
Add-TaskCheck 'owned-root-acl' { Get-Acl -LiteralPath $taskRoot | Select-Object Path,Owner,Sddl }
# This intentionally performs no elevation, credential access, service/policy
# change, broad process inspection or remote operation. Output goes to stdout.
$taskRows | ConvertTo-Json -Depth 8
