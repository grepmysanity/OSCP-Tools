# Original Windows teaching-host collector and own-file ACL retest, CC0-1.0.
# Supplied for Windows execution; not executed in the recorded Linux run.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [switch]$SecurityEvents
)
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'This collector requires Windows. An offline XML/SDDL exercise does not replace its execution.'
}
$destination = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $destination) { throw 'Use a new output folder; prior evidence is retained.' }
New-Item -ItemType Directory -Path $destination | Out-Null
$sandbox = Join-Path ([IO.Path]::GetTempPath()) ('b013-host-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $sandbox | Out-Null
$file = Join-Path $sandbox 'teaching.txt'
$originalAcl = $null
$sections = [Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group
$result = [ordered]@{
    schema_version = 1; checked_at = [DateTime]::UtcNow.ToString('o')
    scope = 'Own temporary file ACL changes only. Host service/firewall/event queries are read-only.'
    execution = 'Actual Windows run only when this script is invoked successfully on Windows.'
    platform = [Environment]::OSVersion.VersionString
    powershell = $PSVersionTable.PSVersion.ToString()
    security_events_requested = [bool]$SecurityEvents
}
try {
    $actor = [Security.Principal.WindowsIdentity]::GetCurrent()
    $result.identity = [ordered]@{ name=$actor.Name; user_sid=$actor.User.Value; token_group_sids=@($actor.Groups | ForEach-Object { $_.Value }) }
    # Keep the native token evidence; directory membership alone is not a token.
    $tokenText = & whoami.exe /all /fo list 2>&1
    $tokenExit = $LASTEXITCODE
    $tokenText | Out-File -LiteralPath (Join-Path $destination 'whoami-all.txt') -Encoding utf8
    $result.native_token = @{ exit_code=$tokenExit; evidence='whoami-all.txt'; limit='Read enabled/deny-only groups, privileges and mandatory label from the actual output; do not infer elevation from an account name.' }
    [IO.File]::WriteAllText($file, "unchanged teaching evidence`n")
    $originalAcl = Get-Acl -LiteralPath $file
    $originalSddl = $originalAcl.GetSecurityDescriptorSddlForm($sections)
    $originalHash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    $changed = New-Object Security.AccessControl.FileSecurity
    $changed.SetSecurityDescriptorSddlForm($originalSddl, $sections)
    $deny = New-Object Security.AccessControl.FileSystemAccessRule($actor.User, [Security.AccessControl.FileSystemRights]::WriteData, [Security.AccessControl.AccessControlType]::Deny)
    $changed.AddAccessRule($deny) | Out-Null
    Set-Acl -LiteralPath $file -AclObject $changed
    $writeStatus = 'allowed'
    try {
        $handle = [IO.File]::Open($file, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
        $handle.Dispose()
    } catch [UnauthorizedAccessException] { $writeStatus = 'denied' }
    $result.acl_retest = [ordered]@{
        original_sddl = $originalSddl
        changed_sddl = (Get-Acl -LiteralPath $file).GetSecurityDescriptorSddlForm($sections)
        requested_operation = 'Open existing own file for write; no content bytes changed.'
        actual_write_status = $writeStatus
    }
    Set-Acl -LiteralPath $file -AclObject $originalAcl
    $restored = (Get-Acl -LiteralPath $file).GetSecurityDescriptorSddlForm($sections)
    $result.acl_retest.restored_sddl = $restored
    $result.acl_retest.restored_exactly = ($restored -eq $originalSddl) -and ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -eq $originalHash)
    $handle = [IO.File]::Open($file, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
    $handle.Dispose()
    $result.acl_retest.restored_write_status = 'allowed'
    try {
        $result.services = @(Get-CimInstance Win32_Service | Sort-Object Name | Select-Object -First 50 Name,StartName,StartMode,State,PathName)
        $result.service_query = 'Collected up to 50 service records; this is not complete service coverage or a modification-rights test.'
    } catch { $result.service_query = 'Blocked: ' + $_.Exception.Message }
    try {
        $result.firewall_profiles = @(Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction)
        $result.firewall_query = 'Read-only profile posture; not effective per-flow rule evaluation.'
    } catch { $result.firewall_query = 'Blocked: ' + $_.Exception.Message }
    $filter = @{ LogName='Application' }
    if ($SecurityEvents) { $filter = @{ LogName='Security'; Id=4624,4625,4672,4688 } }
    try {
        $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 20)
        $xml = '<Events>' + (($events | ForEach-Object { $_.ToXml() }) -join "`n") + '</Events>'
        [IO.File]::WriteAllText((Join-Path $destination 'events.xml'), $xml, (New-Object Text.UTF8Encoding($false)))
        $result.event_query = @{ status='collected'; count=$events.Count; filter=$filter; evidence='events.xml'; limit='Audit configuration, retention, query privileges and time scope determine visibility. No event is not proof of no activity.' }
    } catch { $result.event_query = @{ status='blocked-or-query-error'; filter=$filter; error=$_.Exception.Message } }
    $result.status = if ($result.acl_retest.restored_exactly -and $writeStatus -eq 'denied') { 'local-acl-retest-passed' } else { 'inconclusive' }
} catch {
    $result.status = 'inconclusive'
    $result.error = $_.Exception.Message
} finally {
    if ($originalAcl -and (Test-Path -LiteralPath $file)) {
        try { Set-Acl -LiteralPath $file -AclObject $originalAcl } catch { $result.restore_error = $_.Exception.Message }
    }
    try {
        if (Test-Path -LiteralPath $sandbox) { Remove-Item -LiteralPath $sandbox -Recurse -Force }
        $result.temporary_directory_removed = -not (Test-Path -LiteralPath $sandbox)
    } catch { $result.cleanup_error = $_.Exception.Message }
    $result | ConvertTo-Json -Depth 10 | Out-File -LiteralPath (Join-Path $destination 'windows-run.json') -Encoding utf8
}
if ($result.status -ne 'local-acl-retest-passed' -or $result.restore_error -or $result.cleanup_error) { exit 2 }
exit 0
