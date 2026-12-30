<#
.SYNOPSIS
  Generate a self-signed TLS certificate for the ARTREKHA console.

.DESCRIPTION
  Key entropy is sourced from the platform CSPRNG (CryptoAPI on Windows).
  On Linux with a TPM, the companion gen-self-signed.sh sources from /dev/hwrng.

.PARAMETER CN
  Common Name for the certificate (e.g. artrekha.example.lan).

.PARAMETER SAN
  Subject Alternative Names as an OpenSSL string (e.g. 'DNS:host,IP:1.2.3.4').
  Defaults to DNS:<CN>.

.PARAMETER OutDir
  Directory for the output files (console.crt, console.key).

.PARAMETER Days
  Certificate validity in days. Default 3650 (10 years).

.PARAMETER Bits
  RSA key size. Default 4096.

.EXAMPLE
  .\Gen-SelfSigned.ps1 -CN artrekha.example.lan `
    -SAN 'DNS:artrekha.example.lan,IP:203.0.113.10' `
    -OutDir C:\artrekha\tls
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$CN,

    [string]$SAN,

    [Parameter(Mandatory)]
    [string]$OutDir,

    [int]$Days = 3650,

    [int]$Bits = 4096
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $SAN) { $SAN = "DNS:$CN" }

$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if (-not $openssl) {
    throw "openssl not found on PATH. Install OpenSSL (winget install ShiningLight.OpenSSL) or use the Git-for-Windows copy."
}

if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

$keyPath = Join-Path $OutDir 'console.key'
$crtPath = Join-Path $OutDir 'console.crt'

Write-Host "Generating RSA-$Bits key (platform CSPRNG)"
& openssl genrsa -out $keyPath $Bits 2>$null
if ($LASTEXITCODE -ne 0) { throw "openssl genrsa failed" }

Write-Host "Creating self-signed certificate ($Days days, CN=$CN)"
& openssl req -new -x509 `
    -key $keyPath `
    -out $crtPath `
    -days $Days `
    -subj "/CN=$CN" `
    -addext "subjectAltName=$SAN" 2>$null
if ($LASTEXITCODE -ne 0) { throw "openssl req failed" }

Write-Host ""
& openssl x509 -in $crtPath -noout -subject -ext subjectAltName -dates
Write-Host ""
Write-Host "Key:         $keyPath"
Write-Host "Certificate: $crtPath"
