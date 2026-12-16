# CC0-1.0. UNEXECUTED Windows collector; bounded read-only queries only.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Artifact)
$ErrorActionPreference='Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Native Windows is required; do not infer Windows policy from a different kernel.' }
$item=Get-Item -LiteralPath $Artifact
if ($item.PSIsContainer) { throw 'Select one owned teaching file.' }
$origin=@{status='unqueried'}
try { $origin=@{status='read';value=(Get-Content -LiteralPath $item.FullName -Stream Zone.Identifier -ErrorAction Stop)} }
catch { $origin=@{status='absent-or-query-error';error=$_.Exception.Message} }
$policy=@{status='unqueried'}
try { $policy=@{status='read';xml=(Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop)} }
catch { $policy=@{status='query-error';error=$_.Exception.Message} }
[ordered]@{
  recorded_at=(Get-Date).ToUniversalTime().ToString('o'); host=$env:COMPUTERNAME
  file=$item.Name; sha256=(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
  process_id=$PID; ps_version=$PSVersionTable.PSVersion.ToString()
  pointer_bytes=[IntPtr]::Size; language_mode=$ExecutionContext.SessionState.LanguageMode.ToString()
  execution_policy=(Get-ExecutionPolicy -List | Select-Object Scope,ExecutionPolicy)
  token=(whoami /all | Out-String); token_exit=$LASTEXITCODE
  signature=(Get-AuthenticodeSignature -LiteralPath $item.FullName | Select-Object Status,StatusMessage)
  zone=$origin; effective_applocker=$policy
  native_validation='Observed context only. Policy text does not prove an enforcement decision or successful marker execution.'
} | ConvertTo-Json -Depth 8
