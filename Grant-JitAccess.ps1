<#
.SYNOPSIS
    Accorde une appartenance temporaire à un groupe à privilège (accès juste-à-temps), avec
    expiration enregistrée dans un registre pour révocation ultérieure.

.DESCRIPTION
    Active Directory n'a pas de mécanisme natif d'appartenance à groupe à durée limitée
    accessible simplement (la fonctionnalité PAM de Microsoft nécessite une forêt bastion MIM
    PAM séparée). Ce script construit le mécanisme lui-même : il ajoute la personne au groupe
    demandé, puis enregistre l'accord (qui, quel groupe, jusqu'à quand, pourquoi, par qui) dans
    un registre CSV — Revoke-ExpiredJitAccess.ps1 s'appuie ensuite sur ce registre pour retirer
    l'accès à l'expiration.

    Ne crée jamais le groupe cible s'il n'existe pas : un groupe à privilège doit déjà exister
    avec ses délégations réelles, ce script ne gère que l'appartenance temporaire, pas la
    création de périmètres à privilège.

    Politique (jit-policy.json), vérifiée AVANT toute écriture dans l'annuaire :
      - durée maximale par groupe (MaxDurationMinutes) ;
      - approbateur obligatoire (RequireApprover), distinct du bénéficiaire, du compte qui écrit
        dans l'annuaire et de la personne qui lance le script : principe des 4 yeux ;
      - compte d'administration dédié obligatoire (RequireAdminAccount, AdminAccountPattern) :
        un privilège ne s'accorde pas à un compte nominatif qui sert aussi à la messagerie et à
        la navigation.
    Une demande non conforme est refusée (Status = Refused) avec la liste des motifs.

.PARAMETER SamAccountName
    Compte à qui accorder l'accès temporaire.

.PARAMETER GroupName
    Groupe à privilège cible. Ne jamais utiliser sur Domain Admins ou un groupe sensible réel
    en dehors d'un lab de test.

.PARAMETER DurationMinutes
    Durée de l'accès en minutes. Obligatoire — pas de valeur par défaut implicite qui masquerait
    un oubli de préciser la durée (un accès à privilège sans limite de temps n'est pas du JIT).

.PARAMETER Reason
    Justification de la demande — obligatoire, un accès à privilège sans motif n'est pas
    auditable.

.PARAMETER Server
    Contrôleur de domaine cible. DC1.society.local par défaut.

.PARAMETER Credential
    Identifiants pour le bind AD. Si omis, demandés interactivement. En exploitation : le compte
    de service du JIT (svc-jit-pam), retiré du coffre, qui n'a que le droit de modifier les
    membres des groupes gérés par le JIT. Le registre garde aussi la personne qui lance le script
    (colonne Operator) : avec un compte de service, GrantedBy ne la désigne plus.

.PARAMETER LedgerCsv
    Registre des accords JIT. JIT_Access_Ledger.csv par défaut, créé avec ses en-têtes s'il
    n'existe pas encore.

.PARAMETER ApprovedBy
    Personne qui a approuvé la demande (exigé si la politique du groupe le demande).

.PARAMETER PolicyJson
    Politique d'attribution (jit-policy.json à côté du script par défaut). Absente : aucune
    politique appliquée, avec un avertissement.

.EXAMPLE
    .\Grant-JitAccess.ps1 -SamAccountName "adm-mfabre" -GroupName "PAM-Privileged-Test" -DurationMinutes 2 -Reason "Test JIT" -ApprovedBy "kdupuis"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$SamAccountName,

    [Parameter(Mandatory)]
    [string]$GroupName,

    [Parameter(Mandatory)]
    [int]$DurationMinutes,

    [Parameter(Mandatory)]
    [string]$Reason,

    [string]$Server = "DC1.society.local",

    [System.Management.Automation.PSCredential]$Credential,

    [string]$LedgerCsv = "JIT_Access_Ledger.csv",

    [string]$ApprovedBy,

    [string]$PolicyJson = (Join-Path $PSScriptRoot "jit-policy.json")
)

# -Encoding UTF8 ajoute le BOM sous Windows PowerShell 5.1 mais pas sous PowerShell 7+, où
# Excel (locale FR) lit alors les accents comme du Windows-1252 et les corrompt. On force le
# BOM sur les deux versions.
$csvEncoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }

$result = [PSCustomObject]@{
    SamAccountName = $SamAccountName
    GroupName      = $GroupName
    GrantedAt      = ""
    ExpiresAt      = ""
    Status         = "Failed"
    Error          = ""
}

function Get-SamPart([string]$Name) { if ($Name) { ($Name -split '\\')[-1] } else { '' } }

try {
    # --- Politique : vérifiée avant toute écriture (et avant même la demande d'identifiants) ---
    $policy = $null
    if (Test-Path $PolicyJson) {
        $p = Get-Content $PolicyJson -Raw -Encoding UTF8 | ConvertFrom-Json
        $policy = @($p.Groups | Where-Object { $_.Group -eq $GroupName })[0]
        if (-not $policy) { $policy = $p.Default }
        $adminPattern = $p.AdminAccountPattern
    } else {
        Write-Warning "Politique introuvable ($PolicyJson) : aucune règle d'attribution appliquée."
    }

    $violations = [System.Collections.Generic.List[string]]::new()
    if ($policy) {
        if ($DurationMinutes -gt $policy.MaxDurationMinutes) {
            $violations.Add("durée $DurationMinutes min > maximum $($policy.MaxDurationMinutes) min pour $GroupName")
        }
        if ($policy.RequireAdminAccount -and $SamAccountName -notmatch $adminPattern) {
            $violations.Add("compte nominatif : un privilège s'accorde à un compte d'administration dédié ($adminPattern)")
        }
        if ($policy.RequireApprover) {
            if (-not $ApprovedBy) { $violations.Add("approbateur requis (-ApprovedBy)") }
            elseif ((Get-SamPart $ApprovedBy) -eq (Get-SamPart $SamAccountName) -or
                    (Get-SamPart $ApprovedBy) -eq ((Get-SamPart $SamAccountName) -replace $adminPattern, '')) {
                $violations.Add("le bénéficiaire ne peut pas approuver sa propre demande")
            }
        }
    }
    if ($violations.Count) {
        $result.Status = "Refused"
        throw "Demande refusée par la politique : $($violations -join ' ; ')"
    }

    if (-not $Credential) {
        $Credential = Get-Credential -Message "Identifiants pour le bind sur $Server"
    }
    # Personne qui lance le script : distincte du compte qui écrit dans l'annuaire quand le JIT
    # s'exécute avec son compte de service.
    $operator = "$env:USERDOMAIN\$env:USERNAME"
    if ($policy -and $policy.RequireApprover -and
        (Get-SamPart $ApprovedBy) -in @((Get-SamPart $Credential.UserName), (Get-SamPart $operator))) {
        $result.Status = "Refused"
        throw "Demande refusée par la politique : l'approbateur ne peut pas être celui qui accorde l'accès (4 yeux)"
    }

    Add-ADPrincipalGroupMembership -Identity $SamAccountName -MemberOf $GroupName -Server $Server -Credential $Credential -ErrorAction Stop

    $grantedAt = Get-Date
    $expiresAt = $grantedAt.AddMinutes($DurationMinutes)
    $result.GrantedAt = $grantedAt.ToString("yyyy-MM-dd HH:mm:ss")
    $result.ExpiresAt = $expiresAt.ToString("yyyy-MM-dd HH:mm:ss")

    try {
        # @(...) autour du if : sinon un registre d'une seule ligne est déballé en objet seul, et
        # += échoue sous Windows PowerShell 5.1 (« op_Addition »).
        $ledgerRows = @(if (Test-Path $LedgerCsv) { Import-Csv $LedgerCsv })
        $ledgerRows += [PSCustomObject]@{
            Person     = $SamAccountName
            Group      = $GroupName
            GrantedAt  = $result.GrantedAt
            ExpiresAt  = $result.ExpiresAt
            Reason     = $Reason
            GrantedBy  = $Credential.UserName
            ApprovedBy = $ApprovedBy
            Status     = "Active"
            Operator   = $operator
        }
        # Colonnes explicites : les lignes d'un registre antérieur (sans ApprovedBy ni Operator) sont
        # conservées, Export-Csv ne retenant sinon que les colonnes de la première ligne.
        $ledgerRows | Select-Object Person, Group, GrantedAt, ExpiresAt, Reason, GrantedBy, ApprovedBy, Status, Operator |
            Export-Csv $LedgerCsv -NoTypeInformation -Encoding $csvEncoding -ErrorAction Stop
    }
    catch {
        # Un privilège sans ligne au registre ne serait jamais révoqué : on annule l'attribution.
        $ledgerError = $_.Exception.Message
        $removeError = $null
        try {
            Remove-ADPrincipalGroupMembership -Identity $SamAccountName -MemberOf $GroupName -Server $Server -Credential $Credential -Confirm:$false -ErrorAction Stop
        } catch {
            $removeError = $_.Exception.Message
        }
        if ($removeError) {
            throw "Registre non écrit ($ledgerError) ET retrait impossible ($removeError) : retirer $SamAccountName de $GroupName à la main"
        }
        throw "Registre non écrit ($ledgerError) : attribution annulée, $SamAccountName retiré de $GroupName"
    }

    $result.Status = "Success"
    Write-Host "=== Accès JIT accordé : $SamAccountName -> $GroupName jusqu'au $($result.ExpiresAt) ===" -ForegroundColor Green
}
catch {
    $result.Error = $_.Exception.Message
    $label = if ($result.Status -eq "Refused") { "REFUSÉ" } else { "ERREUR" }
    Write-Host "$label Grant-JitAccess $SamAccountName -> $GroupName : $($_.Exception.Message)" -ForegroundColor Red
}

$result
