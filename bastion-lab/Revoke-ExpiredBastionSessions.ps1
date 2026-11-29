<#
.SYNOPSIS
    Ferme les sessions de bastion arrivées à échéance : coupe la session en cours, supprime la
    connexion Guacamole et change le mot de passe du compte injecté.

.DESCRIPTION
    Pour chaque ligne « Active » de Bastion_Session_Ledger.csv dont l'échéance est passée (ou pour
    le ticket donné par -Ticket, même avant l'échéance) :
      1. coupe la session RDP en cours sur cette connexion, s'il y en a une ;
      2. supprime la connexion : elle disparaît de l'écran de la personne ;
      3. fait tourner le secret dans le coffre (Rotate-VaultSecret.ps1) : le mot de passe injecté
         pendant la session ne vaut plus rien, même s'il avait été capturé ;
      4. passe la ligne à « Expired » (ou « Revoked » avec -Ticket), avec l'heure et la rotation.
         Si la rotation échoue, la ligne passe à « RotationPending » : le mot de passe injecté reste
         valable, la rotation est donc retentée à chaque passage jusqu'à réussir, et le script se
         termine avec le code 1 pour que la tâche planifiée signale l'échec.
    À planifier (toutes les 5 minutes, par exemple) comme Revoke-ExpiredJitAccess.ps1.

.PARAMETER Ticket
    Ferme ce ticket tout de suite, sans attendre l'échéance.

.PARAMETER Credential
    Identifiants AD pour la rotation du mot de passe (demandés si absents).

.EXAMPLE
    .\Revoke-ExpiredBastionSessions.ps1 -Credential (Import-Clixml $env:USERPROFILE\.lab-ad-cred.xml)
#>

[CmdletBinding()]
param(
    [string]$Ticket,
    [System.Management.Automation.PSCredential]$Credential,
    [string]$LedgerCsv,
    [string]$BastionUrl = 'http://localhost:8085/guacamole',
    [string]$Server = 'DC1.society.local'
)

$ErrorActionPreference = 'Stop'
if (-not $LedgerCsv) { $LedgerCsv = Join-Path $PSScriptRoot 'Bastion_Session_Ledger.csv' }
. (Join-Path $PSScriptRoot 'BastionLab.ps1')
$pamRoot = Split-Path $PSScriptRoot -Parent
$csvEncoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }
if (-not (Test-Path $LedgerCsv)) { Write-Host 'Aucune session accordée.'; return }

$ledger = @(Import-Csv $LedgerCsv)
$now = Get-Date
# À fermer : sessions actives échues (ou le ticket demandé), et sessions fermées dont la rotation du
# mot de passe a échoué (RotationPending) : la rotation est retentée jusqu'à réussir.
$due = @($ledger | Where-Object {
    ($_.Status -eq 'RotationPending' -and (-not $Ticket -or $_.Ticket -eq $Ticket)) -or
    ($_.Status -eq 'Active' -and ($(if ($Ticket) { $_.Ticket -eq $Ticket } else { [datetime]$_.ExpiresAt -le $now }))) })
if (-not $due) { Write-Host 'Aucune session à fermer.' -ForegroundColor DarkGray; return }
if (-not $Credential) { $Credential = Get-Credential -Message "Identifiants pour la rotation sur $Server" }

$g = Connect-Bastion -BastionUrl $BastionUrl
$active = Invoke-Bastion $g Get 'activeConnections'
$failed = 0
foreach ($row in $due) {
    # 1. Session en cours sur cette connexion
    $live = @($active.PSObject.Properties | ForEach-Object { $_.Value } | Where-Object connectionIdentifier -eq $row.ConnectionId)
    if ($live) {
        Invoke-Bastion $g Patch 'activeConnections' @($live | ForEach-Object { @{ op = 'remove'; path = "/$($_.identifier)" } }) | Out-Null
        Write-Host "  $($row.Ticket) : session en cours coupée" -ForegroundColor Yellow
    }
    # 2. Connexion supprimée
    try { Invoke-Bastion $g Delete "connections/$($row.ConnectionId)" | Out-Null } catch { Write-Host "  $($row.Ticket) : connexion déjà absente" -ForegroundColor DarkGray }
    # 3. Rotation du mot de passe injecté
    $policy = Get-Content (Join-Path $PSScriptRoot 'bastion-policy.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $secretName = (@($policy.Targets) | Where-Object Name -eq $row.Target | Select-Object -First 1).VaultSecret
    $rot = & (Join-Path $pamRoot 'Rotate-VaultSecret.ps1') -SecretName $secretName -Server $Server -Credential $Credential `
        -VaultJson (Join-Path $pamRoot 'Vault.json') -KeyFile (Join-Path $pamRoot 'vault.key') 6>$null
    # 4. Registre. Sans rotation, le mot de passe injecté reste valable : la ligne n'est pas close.
    # Fermée avant l'échéance (-Ticket), maintenant ou lors d'un passage précédent en échec ?
    $revokedEarly = [bool]$Ticket -or $row.PasswordRotated -like 'Non (révoquée)*'
    if (-not $row.RevokedAt) { $row.RevokedAt = $now.ToString('yyyy-MM-dd HH:mm:ss') }
    if ($rot.Status -eq 'Success') {
        $row.Status = if ($revokedEarly) { 'Revoked' } else { 'Expired' }
        $row.PasswordRotated = 'Oui'
        Write-Host ("  {0} : connexion supprimée, mot de passe de {1} changé" -f $row.Ticket, $row.Account) -ForegroundColor Green
    } else {
        $row.Status = 'RotationPending'
        $row.PasswordRotated = "$(if ($revokedEarly) { 'Non (révoquée)' } else { 'Non' }) : $($rot.Error)"
        $failed++
        Write-Host ("  {0} : connexion supprimée, mais mot de passe de {1} NON changé ({2}) : rotation retentée au prochain passage" -f $row.Ticket, $row.Account, $rot.Error) -ForegroundColor Red
    }
}
$ledger | Export-Csv $LedgerCsv -NoTypeInformation -Encoding $csvEncoding
Write-Host "=== $($due.Count) session(s) traitée(s) -> $LedgerCsv ===" -ForegroundColor Green
if ($failed) { Write-Host "$failed rotation(s) en échec (RotationPending)" -ForegroundColor Red; exit 1 }
