<#
.SYNOPSIS
    Contrôle des sessions d'administration : chaque session à privilège passe par le bastion, sous
    un ticket valide, et elle est enregistrée ; aucune connexion RDP au contrôleur de domaine ne
    contourne le bastion.

.DESCRIPTION
    Sources :
      historique des connexions du bastion (API Guacamole) : qui, vers quoi, quand ;
      enregistrements des sessions (dossier recordings, un par session) ;
      registre des sessions accordées (Bastion_Session_Ledger.csv) ;
      avec -CheckDirectRdp : ouvertures de session RDP sur le DC (journal Sécurité, évènement 4624,
      type 10), lues par WinRM.

    Statut d'une session du bastion :
      Conforme              ticket correspondant, session ouverte entre l'attribution et l'échéance,
                            enregistrement présent ;
      Hors ticket           pas de ticket, ou session hors de sa période de validité ;
      Sans enregistrement   ticket valide mais aucun enregistrement trouvé ;
      Accès de secours      session ouverte avec le compte local guacadmin.
    Une ouverture de session RDP sur le DC avec un autre compte que celui du bastion est signalée
    « RDP hors bastion ».

.EXAMPLE
    .\Test-BastionSessions.ps1 -CheckDirectRdp -Credential (Import-Clixml $env:USERPROFILE\.lab-ad-cred.xml)
#>

[CmdletBinding()]
param(
    [string]$LedgerCsv,
    [string]$RecordingsPath,
    [string]$OutputCsv,
    [string]$BastionUrl = 'http://localhost:8085/guacamole',
    [switch]$CheckDirectRdp,
    [string]$Server = 'DC1.society.local',
    [System.Management.Automation.PSCredential]$Credential,
    [int]$Days = 7
)

$ErrorActionPreference = 'Stop'
if (-not $LedgerCsv)      { $LedgerCsv      = Join-Path $PSScriptRoot 'Bastion_Session_Ledger.csv' }
if (-not $RecordingsPath) { $RecordingsPath = Join-Path $PSScriptRoot 'recordings' }
if (-not $OutputCsv)      { $OutputCsv      = Join-Path $PSScriptRoot 'Bastion_Session_Audit.csv' }
. (Join-Path $PSScriptRoot 'BastionLab.ps1')
$csvEncoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }

$ledger = @(if (Test-Path $LedgerCsv) { Import-Csv $LedgerCsv })
$policy = Get-Content (Join-Path $PSScriptRoot 'bastion-policy.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$bastionAccounts = @($policy.Targets | ForEach-Object { $_.VaultSecret })
$epoch = [datetime]'1970-01-01Z'
function ConvertFrom-Epoch($ms) { if ($ms) { $epoch.AddMilliseconds([double]$ms).ToLocalTime() } }

$g = Connect-Bastion -BastionUrl $BastionUrl
$history = @(Invoke-Bastion $g Get 'history/connections' | ForEach-Object { $_ })
$rows = foreach ($h in $history) {
    $start = ConvertFrom-Epoch $h.startDate; $end = ConvertFrom-Epoch $h.endDate
    $ticket = if ($h.connectionName -match '(BAST-\d{8}-\d{6})') { $Matches[1] } else { '' }
    $grant = $ledger | Where-Object Ticket -eq $ticket | Select-Object -First 1
    $recording = [bool]($h.uuid -and (Test-Path (Join-Path $RecordingsPath $h.uuid)))
    $status = if ($h.username -eq 'guacadmin') { 'Accès de secours' }
              elseif (-not $grant -or $start -lt [datetime]$grant.GrantedAt -or $start -gt [datetime]$grant.ExpiresAt -or $grant.User -ne $h.username) { 'Hors ticket' }
              elseif (-not $recording) { 'Sans enregistrement' }
              else { 'Conforme' }
    [PSCustomObject][ordered]@{
        Source = 'Bastion'; Ticket = $ticket; User = $h.username; Connection = $h.connectionName
        Start = if ($start) { $start.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
        End = if ($end) { $end.ToString('yyyy-MM-dd HH:mm:ss') } else { 'en cours' }
        DurationMinutes = if ($start -and $end) { [math]::Round(($end - $start).TotalMinutes, 1) } else { '' }
        Recording = if ($recording) { 'Oui' } else { 'Non' }
        Reason = if ($grant) { $grant.Reason } else { '' }; ApprovedBy = if ($grant) { $grant.ApprovedBy } else { '' }
        Status = $status
    }
}
$rows = @($rows)

if ($CheckDirectRdp) {
    if (-not $Credential) { $Credential = Get-Credential -Message "Identifiants pour lire le journal de $Server" }
    $since = (Get-Date).AddDays(-$Days)
    $logons = Invoke-Command -ComputerName $Server -Credential $Credential -ArgumentList $since -ScriptBlock { param($since)
        Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = $since } -ErrorAction SilentlyContinue |
            Where-Object { $_.Properties[8].Value -eq 10 } |
            ForEach-Object { [PSCustomObject]@{ Time = $_.TimeCreated; Account = $_.Properties[5].Value; Source = $_.Properties[18].Value } } }
    foreach ($l in @($logons)) {
        $ok = $l.Account -in $bastionAccounts
        $rows += [PSCustomObject][ordered]@{
            Source = 'DC (journal Sécurité)'; Ticket = ''; User = $l.Account; Connection = "RDP depuis $($l.Source)"
            Start = $l.Time.ToString('yyyy-MM-dd HH:mm:ss'); End = ''; DurationMinutes = ''; Recording = ''
            Reason = ''; ApprovedBy = ''; Status = if ($ok) { 'Compte du bastion' } else { 'RDP hors bastion' }
        }
    }
}

$rows | Sort-Object Start | Export-Csv $OutputCsv -NoTypeInformation -Encoding $csvEncoding
Write-Host "=== Sessions d'administration : $($rows.Count) -> $OutputCsv ===" -ForegroundColor Green
$rows | Group-Object Status | Sort-Object Name | ForEach-Object {
    $color = if ($_.Name -in 'Conforme', 'Compte du bastion') { 'Green' } elseif ($_.Name -eq 'Accès de secours') { 'Yellow' } else { 'Red' }
    Write-Host ("  {0,-22} {1}" -f $_.Name, $_.Count) -ForegroundColor $color }
$rows | Where-Object { $_.Status -notin 'Conforme', 'Compte du bastion' } |
    ForEach-Object { Write-Host ("    {0} {1} {2} : {3}" -f $_.Start, $_.User, $_.Connection, $_.Status) -ForegroundColor DarkYellow }
