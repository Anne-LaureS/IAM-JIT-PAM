<#
.SYNOPSIS
    Passage planifié des révocations PAM : accès juste-à-temps échus et sessions de bastion à fermer.
    Lancé toutes les 5 minutes par la tâche planifiée créée par Register-PamRevocationTask.ps1.

.DESCRIPTION
    Les deux scripts de révocation demandent des identifiants AD ; planifiés, personne n'est là pour
    les saisir. Ce script les retire du coffre, et seulement quand il y a quelque chose à faire :
    il lit d'abord les registres, sans quoi chaque passage (288 par jour) consignerait un retrait.

      Accès JIT échus (JIT_Access_Ledger.csv, lignes Active dont l'échéance est passée)
        -> secret de svc-jit-pam, compte de service du JIT : il n'a que le droit de modifier les
           membres des groupes gérés par le JIT, exactement ce que demande la révocation ;
        -> Revoke-ExpiredJitAccess.ps1.

      Sessions de bastion à fermer (bastion-lab\Bastion_Session_Ledger.csv, lignes Active échues
      ou RotationPending)
        -> secret d'adm-bastion-dc lui-même : la fermeture change son mot de passe. Membre des
           Admins du domaine, ce compte est protégé (AdminSDHolder réécrit sa liste d'accès toutes
           les 60 minutes) : aucun droit de réinitialisation ne peut être délégué à un compte de
           service. En administrateur du domaine, il peut en revanche réinitialiser son propre mot
           de passe : la tâche n'a besoin d'aucun autre compte d'administration ;
        -> bastion-lab\Revoke-ExpiredBastionSessions.ps1 (le bastion doit être démarré).

    Chaque passage qui agit, ou qui échoue, ajoute une ligne à logs\pam-revocations.log (non
    versionné). Code de sortie 1 si une étape a échoué : la tâche planifiée le signale.

.PARAMETER Server
    Contrôleur de domaine. DC1.society.local par défaut.

.PARAMETER Domain
    Domaine NetBIOS des comptes de service (SOCIETY par défaut).

.PARAMETER AsOf
    Date de référence des échéances (maintenant par défaut) : pour les tests.

.EXAMPLE
    .\Invoke-PamRevocations.ps1
#>

[CmdletBinding()]
param(
    [string]$Server = 'DC1.society.local',
    [string]$Domain = 'SOCIETY',
    [datetime]$AsOf = (Get-Date)
)

$root = $PSScriptRoot
$vault = @{ VaultJson = Join-Path $root 'Vault.json'; KeyFile = Join-Path $root 'vault.key'; CheckoutLedgerCsv = Join-Path $root 'Vault_Checkout_Ledger.csv' }
$jitLedger = Join-Path $root 'JIT_Access_Ledger.csv'
$bastionLedger = Join-Path $root 'bastion-lab\Bastion_Session_Ledger.csv'
$logFile = Join-Path $root 'logs\pam-revocations.log'
$failed = 0
# Paramètres lus dans des blocs imbriqués (filtres, fonctions), que l'analyseur ne suit pas.
$refDate = $AsOf
$netbiosDomain = $Domain

function Write-RunLog([string]$Message) {
    New-Item -ItemType Directory (Split-Path $logFile) -Force | Out-Null
    $line = "{0}  {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    Add-Content -Path $logFile -Value $line -Encoding UTF8
    Write-Host $line
}

function Get-DueRow([string]$Path, [scriptblock]$IsDue) {
    if (-not (Test-Path $Path)) { return @() }
    @(Import-Csv $Path | Where-Object $IsDue)
}

function Get-VaultCredential([string]$SecretName, [string]$Reason) {
    $s = & (Join-Path $root 'Get-VaultSecret.ps1') -SecretName $SecretName -Reason $Reason @vault 6> $null
    if ($s.Status -ne 'Success') { throw "secret $SecretName indisponible dans le coffre : $($s.Error)" }
    New-Object System.Management.Automation.PSCredential("$netbiosDomain\$SecretName", $s.Secret)
}

# --- Accès juste-à-temps échus ---
# @() : sous Windows PowerShell 5.1, une seule ligne due reviendrait déballée, et .Count serait vide.
$jitDue = @(Get-DueRow $jitLedger { $_.Status -eq 'Active' -and [datetime]::ParseExact($_.ExpiresAt, 'yyyy-MM-dd HH:mm:ss', $null) -le $refDate })
if ($jitDue.Count) {
    try {
        $cred = Get-VaultCredential 'svc-jit-pam' "Révocation planifiée : $($jitDue.Count) accès JIT échu(s)"
        $global:LASTEXITCODE = 0
        & (Join-Path $root 'Revoke-ExpiredJitAccess.ps1') -Server $Server -Credential $cred -LedgerCsv $jitLedger 6> $null
        if ($LASTEXITCODE) { throw "Revoke-ExpiredJitAccess.ps1 a terminé avec le code $LASTEXITCODE" }
        Write-RunLog "JIT : $($jitDue.Count) accès échu(s) traité(s) ($(($jitDue | ForEach-Object { "$($_.Person) -> $($_.Group)" }) -join ', '))"
    } catch {
        $failed++
        Write-RunLog "JIT : ÉCHEC - $($_.Exception.Message)"
    }
}

# --- Sessions de bastion à fermer ---
$bastionDue = @(Get-DueRow $bastionLedger { $_.Status -eq 'RotationPending' -or ($_.Status -eq 'Active' -and [datetime]$_.ExpiresAt -le $refDate) })
if ($bastionDue.Count) {
    try {
        $cred = Get-VaultCredential 'adm-bastion-dc' "Fermeture planifiée : $($bastionDue.Count) session(s) de bastion"
        $global:LASTEXITCODE = 0
        & (Join-Path $root 'bastion-lab\Revoke-ExpiredBastionSessions.ps1') -Server $Server -Credential $cred -LedgerCsv $bastionLedger 6> $null
        if ($LASTEXITCODE) { throw "Revoke-ExpiredBastionSessions.ps1 a terminé avec le code $LASTEXITCODE" }
        Write-RunLog "Bastion : $($bastionDue.Count) session(s) fermée(s) ($(($bastionDue | ForEach-Object Ticket) -join ', '))"
    } catch {
        $failed++
        Write-RunLog "Bastion : ÉCHEC - $($_.Exception.Message)"
    }
}

if ($failed) { exit 1 }
