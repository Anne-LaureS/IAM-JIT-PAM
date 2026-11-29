<#
.SYNOPSIS
    Inventaire du coffre sans aucun secret : quels comptes y sont, quand leur secret a tourné, combien
    de fois il a été retiré. Lu par la revue des identités non humaines (IAM-Access-Recertification).

.DESCRIPTION
    Vault.json et le registre des retraits ne sont jamais versionnés (secret chiffré, nom du poste de
    la personne qui retire). Ce script en extrait les seules métadonnées utiles à la gouvernance :
      SecretName, SamAccountName, LastRotated   (Vault.json, sans le secret chiffré)
      Checkouts, LastCheckout                   (Vault_Checkout_Ledger.csv, sans qui ni pourquoi)
    Le fichier produit peut être publié.

.EXAMPLE
    .\Export-VaultInventory.ps1
#>

[CmdletBinding()]
param(
    [string]$VaultJson,
    [string]$CheckoutLedgerCsv,
    [string]$OutputCsv
)

$ErrorActionPreference = 'Stop'
if (-not $VaultJson)         { $VaultJson         = Join-Path $PSScriptRoot 'Vault.json' }
if (-not $CheckoutLedgerCsv) { $CheckoutLedgerCsv = Join-Path $PSScriptRoot 'Vault_Checkout_Ledger.csv' }
if (-not $OutputCsv)         { $OutputCsv         = Join-Path $PSScriptRoot 'Vault_Inventory.csv' }
$csvEncoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }

if (-not (Test-Path $VaultJson)) { throw "Coffre introuvable : $VaultJson" }
$entries = @(Get-Content $VaultJson -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ })
$checkouts = @(if (Test-Path $CheckoutLedgerCsv) { Import-Csv $CheckoutLedgerCsv })

$rows = foreach ($e in $entries | Sort-Object SecretName) {
    $mine = @($checkouts | Where-Object SecretName -eq $e.SecretName)
    [PSCustomObject][ordered]@{
        SecretName     = $e.SecretName
        SamAccountName = $e.SamAccountName
        LastRotated    = $e.LastRotated
        Checkouts      = $mine.Count
        LastCheckout   = if ($mine) { ($mine | ForEach-Object CheckedOutAt | Sort-Object | Select-Object -Last 1) } else { '' }
    }
}
@($rows) | Export-Csv $OutputCsv -NoTypeInformation -Encoding $csvEncoding
Write-Host "=== Inventaire du coffre (sans secret) : $(@($rows).Count) secret(s) -> $OutputCsv ===" -ForegroundColor Green
