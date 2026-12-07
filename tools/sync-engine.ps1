# Copy a released engine into engine/ byte-for-byte as it was signed, and check the signature's hash.
#   .\tools\sync-engine.ps1 -Template <path to the released agent template> -Signature <its .sig.json>
# The template is stored without a BOM and with CRLF line ends: exactly the bytes the publisher signed.
# The signature itself (RSA, publisher keys) is checked by every agent against the keys inside the template.
param(
    [Parameter(Mandatory)] [string]$Template,
    [Parameter(Mandatory)] [string]$Signature
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$t = [IO.File]::ReadAllText((Resolve-Path $Template))
if ($t.Length -and [int]$t[0] -eq 0xFEFF) { $t = $t.Substring(1) }
$t = [regex]::Replace($t, '\r?\n', "`r`n")
$bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($t)
if (@($bytes | Where-Object { $_ -gt 127 }).Count) { throw 'The engine must be ASCII only (Windows PowerShell 5.1).' }

$sig = Get-Content -LiteralPath $Signature -Raw | ConvertFrom-Json
$m = [string]$sig.manifest | ConvertFrom-Json
if ($m.format -ne 'itinv-agent-code-1' -or $m.product -ne 'it-inventory-agent') { throw 'Not an agent code signature.' }
$sha = -join ([Security.Cryptography.SHA256]::Create().ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') })
if ($sha -ne $m.sha256) { throw "The template does not match its signature (template $sha, signed $($m.sha256))." }

[IO.File]::WriteAllBytes((Join-Path $repo 'engine\agent-template.ps1'), $bytes)
Copy-Item -LiteralPath $Signature -Destination (Join-Path $repo 'engine\agent-template.sig.json') -Force
Set-Content -Path (Join-Path $repo 'engine\VERSION') -Value $m.version -Encoding ASCII -NoNewline
Write-Host "engine/ is now agent v$($m.version) (sha256 $sha)" -ForegroundColor Green
