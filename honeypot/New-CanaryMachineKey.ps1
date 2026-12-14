<#
.SYNOPSIS  Generate a unique CANARY machine key set for one NemesIIS decoy and register it locally.
.DESCRIPTION
  Produces AES/HMACSHA256 keys (same algorithms as Microsoft's Dec 11, 2026 key generator), a canary ID, and appends a record
  (ID, decoy name, time, SHA-256 fingerprints - not the keys) to canary_registry.csv. Paste the keys into web.config.decoy.
  If a canary key or its fingerprint later shows up in a forged cookie, an operator's leaked workspace, or a paste site,
  the ID tells you exactly which decoy and which theft window it came from. Read-only except for the registry CSV it writes.
#>
param([Parameter(Mandatory)][string]$DecoyName, [string]$Registry = (Join-Path $PSScriptRoot 'canary_registry.csv'))
function ToHex([byte[]]$b) { ($b | ForEach-Object { $_.ToString('X2') }) -join '' }
function Fp([string]$s) { $h = [Security.Cryptography.SHA256]::Create(); try { (ToHex $h.ComputeHash([Text.Encoding]::UTF8.GetBytes($s))).Substring(0,16) } finally { $h.Dispose() } }
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$v = New-Object byte[] 64; $d = New-Object byte[] 32; $rng.GetBytes($v); $rng.GetBytes($d); $rng.Dispose()
$vk = ToHex $v; $dk = ToHex $d
$id = 'NMSCAN-' + [guid]::NewGuid().ToString('N').Substring(0,12)
[pscustomobject]@{ CanaryId = $id; Decoy = $DecoyName; CreatedUtc = (Get-Date).ToUniversalTime().ToString('o'); ValidationFp = (Fp $vk); DecryptionFp = (Fp $dk) } | Export-Csv -LiteralPath $Registry -Append -NoTypeInformation
Write-Output ('CANARY_ID             = {0}' -f $id)
Write-Output ('CANARY_VALIDATION_KEY = {0}' -f $vk)
Write-Output ('CANARY_DECRYPTION_KEY = {0}' -f $dk)
Write-Output 'Store these only on the decoy. Never reuse them on a real server.'
