<#
.SYNOPSIS
    Retire l'appartenance aux groupes à privilège dont l'accès juste-à-temps a expiré, d'après
    le registre tenu par Grant-JitAccess.ps1.

.DESCRIPTION
    Pensé pour tourner périodiquement (tâche planifiée en production, ex: toutes les 5 minutes)
    — ce script est le mécanisme de révocation qui referme la boucle ouverte par
    Grant-JitAccess.ps1. Ne casse jamais sur une ligne : un accès déjà retiré manuellement entre
    temps est signalé (ExpiredManually), pas traité comme une erreur bloquante pour le reste du lot.
    Si le retrait échoue alors que la personne est encore membre du groupe, ou que l'annuaire ne
    permet pas de le vérifier, la ligne reste Active pour être retentée au passage suivant, et le
    script se termine avec le code 1 pour que la tâche planifiée signale l'échec.

.PARAMETER Server
    Contrôleur de domaine cible. DC1.society.local par défaut.

.PARAMETER Credential
    Identifiants pour le bind AD. Si omis, demandés interactivement.

.PARAMETER LedgerCsv
    Registre des accords JIT tenu par Grant-JitAccess.ps1. JIT_Access_Ledger.csv par défaut.

.EXAMPLE
    .\Revoke-ExpiredJitAccess.ps1
#>

[CmdletBinding()]
param(
    [string]$Server = "DC1.society.local",

    [System.Management.Automation.PSCredential]$Credential,

    [string]$LedgerCsv = "JIT_Access_Ledger.csv"
)

# -Encoding UTF8 ajoute le BOM sous Windows PowerShell 5.1 mais pas sous PowerShell 7+, où
# Excel (locale FR) lit alors les accents comme du Windows-1252 et les corrompt. On force le
# BOM sur les deux versions.
$csvEncoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }

if (-not (Test-Path $LedgerCsv)) {
    Write-Host "Aucun registre trouvé ($LedgerCsv) — rien à traiter." -ForegroundColor Green
    exit 0
}

if (-not $Credential) {
    $Credential = Get-Credential -Message "Identifiants pour le bind sur $Server"
}

$ledgerRows = @(Import-Csv $LedgerCsv)
$now = Get-Date

$expiredCount = 0
$alreadyRemovedCount = 0
$stillActiveCount = 0
$failedCount = 0

foreach ($row in $ledgerRows) {
    if ($row.Status -ne "Active") { continue }

    $expiresAt = [datetime]::ParseExact($row.ExpiresAt, "yyyy-MM-dd HH:mm:ss", $null)
    if ($expiresAt -gt $now) {
        $stillActiveCount++
        continue
    }

    try {
        Remove-ADPrincipalGroupMembership -Identity $row.Person -MemberOf $row.Group -Server $Server -Credential $Credential -Confirm:$false -ErrorAction Stop
        $row.Status = "Expired"
        $expiredCount++
        Write-Host "=== Accès JIT révoqué : $($row.Person) -> $($row.Group) (expiré le $($row.ExpiresAt)) ===" -ForegroundColor Green
    }
    catch {
        # Le retrait a échoué : on ne conclut qu'après avoir vérifié l'appartenance. Une erreur
        # passagère (DC injoignable, droits) ne doit jamais faire passer pour retiré un privilège
        # toujours en place : la ligne resterait sinon hors de toute révocation future.
        $removeError = $_.Exception.Message
        $state = try {
            $groupDn = (Get-ADGroup -Identity $row.Group -Server $Server -Credential $Credential -ErrorAction Stop).DistinguishedName
            $memberOf = @((Get-ADUser -Identity $row.Person -Properties MemberOf -Server $Server -Credential $Credential -ErrorAction Stop).MemberOf)
            if ($memberOf -contains $groupDn) { 'StillMember' } else { 'Gone' }
        } catch {
            # Compte ou groupe supprimé : le privilège n'existe plus. Toute autre erreur : inconnu.
            if ($_.Exception.GetType().Name -eq 'ADIdentityNotFoundException') { 'Gone' } else { 'Unknown' }
        }
        if ($state -eq 'Gone') {
            $row.Status = "ExpiredManually"
            $alreadyRemovedCount++
            Write-Host "ATTENTION : $($row.Person) -> $($row.Group) déjà retiré ou introuvable — marqué ExpiredManually." -ForegroundColor Yellow
        } else {
            $failedCount++
            Write-Host "ERREUR : $($row.Person) -> $($row.Group) non retiré ($removeError) — reste Active, retenté au prochain passage." -ForegroundColor Red
        }
    }
}

$ledgerRows | Export-Csv $LedgerCsv -NoTypeInformation -Encoding $csvEncoding

Write-Host ""
Write-Host "=== Résumé ===" -ForegroundColor Cyan
Write-Host "Accès révoqués à l'expiration : $expiredCount" -ForegroundColor Green
Write-Host "Déjà retirés manuellement (signalés) : $alreadyRemovedCount" -ForegroundColor Yellow
Write-Host "Toujours actifs (pas encore expirés) : $stillActiveCount"
if ($failedCount) {
    Write-Host "Expirés mais NON retirés (retentés au prochain passage) : $failedCount" -ForegroundColor Red
    # Code de sortie non nul : la tâche planifiée signale l'échec.
    exit 1
}
