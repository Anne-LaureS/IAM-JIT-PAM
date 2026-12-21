<#
.SYNOPSIS
    Revue des comptes à privilèges : qui détient un rôle d'administration, avec quel type de
    compte, et ce compte est-il catalogué, attribué à un propriétaire et encore utilisé ?

.DESCRIPTION
    Croise trois sources, sans accès à l'annuaire (fichiers seulement) :
      - l'audit des rôles (qui détient quel rôle) : un rôle dont le nom correspond à
        -PrivilegedRolePattern (« Admin » par défaut) est un rôle à privilège ;
      - l'inventaire des comptes (état, dernière connexion) ;
      - le registre des comptes techniques, qui sert de catalogue des comptes privilégiés et
        techniques (type Admin, Service, Builtin, Test ; propriétaire).

    Pour chaque compte qui détient un rôle à privilège, et pour chaque compte du catalogue :
      Compte nominatif     un privilège porté par un compte de tous les jours (messagerie,
                           navigation) : il faut un compte d'administration dédié ;
      Non catalogué        un compte privilégié absent du registre ;
      Sans propriétaire    un compte d'administration ou de service sans propriétaire identifié ;
      Dormant              pas de connexion depuis -DormantDays jours (et, avec
                           -FlagNeverLoggedOn, aucune connexion enregistrée : à n'activer que si
                           l'annuaire renseigne bien la dernière connexion) ;
      Désactivé, rôles     un compte désactivé qui garde des rôles à privilège.

    Résultat : une ligne par compte, avec ses écarts, et un résumé (comptes conformes / à traiter).

    Par défaut, la revue porte sur l'état actuel de l'annuaire : les rôles viennent du dernier relevé daté
    d'IAM-Access-Recertification (releves\AAAA-MM-JJ\Audit_ResolveNested.csv) et les comptes désactivés de
    l'inventaire de ce relevé. L'inventaire complet (dernières connexions) reste celui de sample-data : la
    dormance est donc évaluée au plus tard à la date de cet inventaire, la seule où les connexions sont connues.

.PARAMETER AuditCsv
    Audit des rôles (Application, Role, Members). Par défaut, celui du dernier relevé.

.PARAMETER AccountsCsv
    Inventaire des comptes (SamAccountName, Name, Enabled, LastLogon).

.PARAMETER RegisterCsv
    Registre des comptes techniques (SamAccountName, Type, Owner).

.PARAMETER PrivilegedRolePattern
    Expression régulière qui repère un rôle à privilège (« Admin » par défaut).

.PARAMETER DormantDays
    Seuil d'inactivité, en jours (90 par défaut).

.PARAMETER FlagNeverLoggedOn
    Signale aussi les comptes sans aucune date de connexion.

.PARAMETER AsOf
    Date de référence (date du relevé par défaut, aujourd'hui avec -SampleOnly).

.PARAMETER ReleveRoot
    Dossier des relevés datés (releves d'IAM-Access-Recertification, dépôt voisin, par défaut).

.PARAMETER SampleOnly
    Ignore les relevés : rôles et comptes lus dans les seules données d'exemple (audit d'origine).

.PARAMETER OutputCsv
    Résultat de la revue.

.EXAMPLE
    .\Get-PrivilegedAccountReview.ps1
#>

[CmdletBinding()]
param(
    [string]$AuditCsv,
    [string]$AccountsCsv,
    [string]$RegisterCsv,
    [string]$PrivilegedRolePattern = 'Admin',
    [int]$DormantDays = 90,
    [switch]$FlagNeverLoggedOn,
    [datetime]$AsOf = (Get-Date),
    [string]$OutputCsv = "Privileged_Account_Review.csv",
    [string]$ReleveRoot,
    [switch]$SampleOnly
)

# Valeurs par défaut calculées ici : sous Windows PowerShell 5.1, $PSScriptRoot est vide dans
# le bloc param. Par défaut, les données d'exemple d'IAM-Access-Recertification (dépôt voisin).
$sample = Join-Path $PSScriptRoot "..\IAM-Access-Recertification\sample-data"
if (-not $ReleveRoot) { $ReleveRoot = Join-Path $PSScriptRoot "..\IAM-Access-Recertification\releves" }

# Dernier relevé daté (AAAA-MM-JJ ou AAAA-MM-JJ-N) : rôles détenus aujourd'hui et comptes désactivés depuis.
$releve = $null; $disabledLogins = @{}
if (-not $SampleOnly -and -not $AuditCsv -and (Test-Path -LiteralPath $ReleveRoot)) {
    $releve = Get-ChildItem -LiteralPath $ReleveRoot -Directory |
        Where-Object { $_.Name -match '^\d{4}-\d{2}-\d{2}(-\d+)?$' -and (Test-Path -LiteralPath (Join-Path $_.FullName 'Audit_ResolveNested.csv')) } |
        Sort-Object { [datetime]$_.Name.Substring(0, 10) }, { if ($_.Name.Length -gt 10) { [int]$_.Name.Substring(11) } else { 1 } } |
        Select-Object -Last 1
}
if ($releve) {
    $AuditCsv = Join-Path $releve.FullName 'Audit_ResolveNested.csv'
    if (-not $PSBoundParameters.ContainsKey('AsOf')) { $AsOf = [datetime]$releve.Name.Substring(0, 10) }
    $releveInventory = Join-Path $releve.FullName 'Accounts_Inventory.csv'
    if (Test-Path -LiteralPath $releveInventory) {
        foreach ($d in (Import-Csv $releveInventory | Where-Object Enabled -eq 'False')) { $disabledLogins[$d.SamAccountName] = $true }
    }
}
if (-not $AuditCsv)    { $AuditCsv    = Join-Path $sample "LDAP_Applications_Roles_Audit.csv" }
if (-not $AccountsCsv) { $AccountsCsv = Join-Path $sample "Accounts_Inventory.csv" }
if (-not $RegisterCsv) { $RegisterCsv = Join-Path $sample "Technical_Accounts_Register.csv" }

foreach ($f in $AuditCsv, $AccountsCsv, $RegisterCsv) {
    if (-not (Test-Path $f)) { Write-Host "Fichier introuvable : $f" -ForegroundColor Red; exit 1 }
}
$csvEncoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }

$accounts = @(Import-Csv $AccountsCsv)
# Un compte désactivé depuis l'inventaire complet l'est d'après le relevé.
foreach ($a in $accounts) { if ($disabledLogins.ContainsKey($a.SamAccountName)) { $a.Enabled = 'False' } }
# Les dernières connexions ne sont connues qu'à la date de l'inventaire : la dormance se mesure au plus tard à cette date.
$inventoryDate = @($accounts | ForEach-Object { $_.LastLogon, $_.WhenCreated, $_.PasswordLastSet } |
    Where-Object { $_ } | ForEach-Object { [datetime]$_ } | Sort-Object -Descending | Select-Object -First 1)
$dormancyAsOf = if ($inventoryDate -and $inventoryDate[0] -lt $AsOf) { $inventoryDate[0] } else { $AsOf }
$register = @{}
foreach ($r in (Import-Csv $RegisterCsv)) { $register[$r.SamAccountName] = $r }

# L'audit cite un membre par son nom affiché ou par son identifiant : on retrouve le compte.
$byName = @{}; $bySam = @{}
foreach ($a in $accounts) { $byName[$a.Name] = $a; $bySam[$a.SamAccountName] = $a }
function Resolve-Account([string]$member) {
    if ($bySam.ContainsKey($member)) { return $bySam[$member] }
    if ($byName.ContainsKey($member)) { return $byName[$member] }
    return $null
}

# Rôles à privilège détenus, par compte
$privRoles = @{}
foreach ($row in (Import-Csv $AuditCsv | Where-Object { $_.Role -match $PrivilegedRolePattern -and $_.Members })) {
    foreach ($m in ($row.Members -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        $acc = Resolve-Account $m
        $sam = if ($acc) { $acc.SamAccountName } else { $m }
        if (-not $privRoles.ContainsKey($sam)) { $privRoles[$sam] = [System.Collections.Generic.List[string]]::new() }
        $privRoles[$sam].Add($row.Role)
    }
}

# Périmètre : comptes à rôle privilégié + comptes du catalogue
$scope = @($privRoles.Keys) + @($register.Keys) | Sort-Object -Unique

$review = foreach ($sam in $scope) {
    $acc = $bySam[$sam]
    $reg = $register[$sam]
    $roles = if ($privRoles.ContainsKey($sam)) { @($privRoles[$sam] | Sort-Object -Unique) } else { @() }
    $type = if ($reg) { $reg.Type } elseif ($sam -match '(?i)admin') { 'Non catalogué' } else { 'Nominatif' }
    $findings = [System.Collections.Generic.List[string]]::new()

    if ($roles -and -not $reg -and $sam -notmatch '(?i)admin') {
        $findings.Add("Compte nominatif avec privilège : créer un compte d'administration dédié")
    }
    elseif ($roles -and -not $reg) {
        $findings.Add("Compte privilégié absent du catalogue")
    }
    if ($reg -and $reg.Type -in 'Admin', 'Service' -and -not $reg.Owner) {
        $findings.Add("Sans propriétaire identifié")
    }
    $enabled = if ($acc) { $acc.Enabled -eq 'True' } else { $null }
    $lastLogon = if ($acc -and $acc.LastLogon) { [datetime]$acc.LastLogon } else { $null }
    $idle = if ($lastLogon) { [int]($dormancyAsOf.Date - $lastLogon.Date).TotalDays } else { $null }
    if ($enabled -eq $false -and $roles) { $findings.Add("Désactivé mais garde des rôles à privilège") }
    elseif ($enabled -and $type -ne 'Builtin') {
        if ($null -eq $lastLogon -and $FlagNeverLoggedOn -and ($roles -or $type -in 'Admin', 'Service')) { $findings.Add("Jamais connecté") }
        elseif ($idle -gt $DormantDays) { $findings.Add("Dormant : $idle jours sans connexion") }
    }
    if ($reg -and $reg.Type -eq 'Test' -and $enabled) { $findings.Add("Compte de test actif") }

    [PSCustomObject]@{
        SamAccountName  = $sam
        Name            = if ($acc) { $acc.Name } else { '' }
        AccountType     = $type
        InCatalog       = if ($reg) { 'Oui' } else { 'Non' }
        Owner           = if ($reg) { $reg.Owner } else { '' }
        Enabled         = if ($null -eq $enabled) { 'Inconnu' } elseif ($enabled) { 'Oui' } else { 'Non' }
        LastLogon       = if ($lastLogon) { $lastLogon.ToString('yyyy-MM-dd') } else { '' }
        PrivilegedRoles = $roles -join '; '
        Compliant       = if ($findings.Count) { 'Non' } else { 'Oui' }
        Findings        = $findings -join ' ; '
    }
}

$review | Sort-Object Compliant, AccountType, SamAccountName | Export-Csv $OutputCsv -NoTypeInformation -Encoding $csvEncoding

$withRoles = @($review | Where-Object PrivilegedRoles)
$nominative = @($review | Where-Object { $_.Findings -like 'Compte nominatif*' })
$ok = @($review | Where-Object Compliant -eq 'Oui').Count
Write-Host ""
Write-Host "=== Revue des comptes à privilèges -> $OutputCsv ===" -ForegroundColor Cyan
$source = if ($releve) { "dernier relevé $($releve.Name) ($($disabledLogins.Count) comptes désactivés)" } else { 'données d''exemple (audit d''origine)' }
Write-Host ("  Rôles : {0} ; dormance mesurée au {1:yyyy-MM-dd}" -f $source, $dormancyAsOf)
Write-Host ("  {0} comptes examinés (détenteurs d'un rôle à privilège + catalogue) : {1} conformes, {2} à traiter" -f $review.Count, $ok, ($review.Count - $ok))
Write-Host ("  {0} comptes détiennent un rôle à privilège, dont {1} comptes nominatifs" -f $withRoles.Count, $nominative.Count) -ForegroundColor Yellow
$review | Where-Object Compliant -eq 'Non' | Group-Object { ($_.Findings -split ' ; ')[0] -replace ' :.*', '' } |
    Sort-Object Count -Descending | ForEach-Object { Write-Host ("    {0,-60} {1}" -f $_.Name, $_.Count) }
