<#
.SYNOPSIS
    Crée (ou remplace) la tâche planifiée qui lance Invoke-PamRevocations.ps1 toutes les 5 minutes.

.DESCRIPTION
    Tâche « IAM-JIT-PAM - révocations », dossier \IAM\ du Planificateur de tâches :
      - toutes les 5 minutes, sans limite de fin ;
      - sous le compte Windows qui l'enregistre, même session fermée, SANS mot de passe stocké
        (ouverture de session S4U) : la tâche n'utilise pas les identifiants réseau de ce compte,
        elle s'authentifie dans l'annuaire avec les comptes retirés du coffre ;
      - une seule instance à la fois, arrêtée au bout de 4 minutes si elle bloque ;
      - Windows PowerShell 5.1 (présent partout), comme le reste du dépôt.
    Le code de sortie d'Invoke-PamRevocations.ps1 apparaît dans « Résultat de la dernière
    exécution » : 0 tout va bien, 1 une révocation a échoué (détail dans logs\pam-revocations.log).

    À lancer dans un PowerShell administrateur (S4U l'exige).

.PARAMETER Remove
    Supprime la tâche.

.PARAMETER DefinitionOnly
    Construit la définition de la tâche sans l'enregistrer (pour les tests).

.EXAMPLE
    .\Register-PamRevocationTask.ps1
#>

[CmdletBinding()]
param(
    [string]$TaskName = 'IAM-JIT-PAM - révocations',
    [string]$TaskPath = '\IAM\',
    [int]$IntervalMinutes = 5,
    [switch]$Remove,
    [switch]$DefinitionOnly
)

$ErrorActionPreference = 'Stop'

if ($Remove) {
    Unregister-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -Confirm:$false
    Write-Host "Tâche supprimée : $TaskPath$TaskName" -ForegroundColor Yellow
    return
}

$script = Join-Path $PSScriptRoot 'Invoke-PamRevocations.ps1'
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`"" -WorkingDirectory $PSScriptRoot
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).Date -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType S4U -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 4) `
    -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$task = New-ScheduledTask -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description "Révocations PAM (IAM-JIT-PAM) : accès juste-à-temps échus, sessions de bastion à fermer. Identifiants retirés du coffre, uniquement s'il y a quelque chose à révoquer."

if ($DefinitionOnly) { return $task }

Register-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -InputObject $task -Force | Out-Null
Write-Host "=== Tâche enregistrée : $TaskPath$TaskName, toutes les $IntervalMinutes minutes, compte $user (S4U, sans mot de passe stocké) ===" -ForegroundColor Green
