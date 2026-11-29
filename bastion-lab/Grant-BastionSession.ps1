<#
.SYNOPSIS
    Accorde, juste à temps, une session d'administration par le bastion : une connexion Guacamole
    vers la cible, visible de la seule personne autorisée, pour une durée limitée, avec le mot de
    passe du compte d'administration injecté depuis le coffre et la session enregistrée.

.DESCRIPTION
    Contrôles de bastion-policy.json, avant toute écriture :
      la cible existe ; la durée ne dépasse pas MaxDurationMinutes ; le motif est renseigné ;
      si RequireApprover, un approbateur est nommé, différent de la personne et de celle qui
      accorde.
    Puis :
      1. retrait du secret dans le coffre (Get-VaultSecret.ps1 : motif et ticket consignés dans
         Vault_Checkout_Ledger.csv), en SecureString : jamais affiché ;
      2. création de la connexion Guacamole « <cible> - <ticket> » : compte et mot de passe
         injectés, enregistrement vidéo et frappes clavier, une seule session à la fois ;
      3. droit de lecture de cette connexion pour la personne, et pour elle seule ;
      4. ligne dans Bastion_Session_Ledger.csv (ticket, personne, cible, échéance, motif,
         approbateur, connexion).
    À l'échéance, Revoke-ExpiredBastionSessions.ps1 coupe la session, supprime la connexion et
    change le mot de passe du compte (le mot de passe injecté ne sert plus à rien).

.PARAMETER User
    Utilisateur du bastion (identifiant Okta « sub » pour une connexion par Okta).

.PARAMETER Target
    Cible déclarée dans bastion-policy.json (DC1).

.EXAMPLE
    .\Grant-BastionSession.ps1 -User 00u1abcd -Target DC1 -DurationMinutes 30 -Reason "Mise à jour GPO" -ApprovedBy kdupuis
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$User,
    [Parameter(Mandatory)] [string]$Target,
    [Parameter(Mandatory)] [int]$DurationMinutes,
    [Parameter(Mandatory)] [string]$Reason,
    [string]$ApprovedBy,
    [string]$PolicyJson,
    [string]$LedgerCsv,
    [string]$BastionUrl = 'http://localhost:8085/guacamole'
)

$ErrorActionPreference = 'Stop'
if (-not $PolicyJson) { $PolicyJson = Join-Path $PSScriptRoot 'bastion-policy.json' }
if (-not $LedgerCsv)  { $LedgerCsv  = Join-Path $PSScriptRoot 'Bastion_Session_Ledger.csv' }
. (Join-Path $PSScriptRoot 'BastionLab.ps1')
$pamRoot = Split-Path $PSScriptRoot -Parent
$csvEncoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }
$grantedBy = "$env:USERDOMAIN\$env:USERNAME"

# --- Politique ---
$policy = Get-Content $PolicyJson -Raw -Encoding UTF8 | ConvertFrom-Json
$t = @($policy.Targets) | Where-Object Name -eq $Target | Select-Object -First 1
$violations = @()
if (-not $t) { $violations += "cible inconnue : $Target" }
else {
    if ($DurationMinutes -le 0 -or $DurationMinutes -gt $t.MaxDurationMinutes) { $violations += "durée de $DurationMinutes min hors politique (1 à $($t.MaxDurationMinutes))" }
    if ($t.RequireApprover -and -not $ApprovedBy) { $violations += 'approbateur obligatoire' }
    if ($ApprovedBy -and ($ApprovedBy -eq $User -or $ApprovedBy -eq $env:USERNAME)) { $violations += "l'approbateur doit être une autre personne que le demandeur et celle qui accorde" }
}
if (-not $Reason.Trim()) { $violations += 'motif obligatoire' }
if ($violations) { Write-Host "Session refusée : $($violations -join ' ; ')" -ForegroundColor Red; exit 1 }

$g = Connect-Bastion -BastionUrl $BastionUrl
if (-not (Get-BastionUser $g $User)) { Write-Host "Utilisateur inconnu du bastion : $User (Set-BastionOktaSso.ps1)" -ForegroundColor Red; exit 1 }

$now = Get-Date
$ticket = 'BAST-' + $now.ToString('yyyyMMdd-HHmmss')
$expires = $now.AddMinutes($DurationMinutes)

# --- 1. Secret, retiré du coffre et jamais affiché ---
$secret = & (Join-Path $pamRoot 'Get-VaultSecret.ps1') -SecretName $t.VaultSecret -Reason "Session bastion $ticket ($Target) : $Reason" `
    -VaultJson (Join-Path $pamRoot 'Vault.json') -KeyFile (Join-Path $pamRoot 'vault.key') -CheckoutLedgerCsv (Join-Path $pamRoot 'Vault_Checkout_Ledger.csv') 6>$null
if (-not $secret.Secret) { Write-Host "Secret indisponible dans le coffre : $($t.VaultSecret)" -ForegroundColor Red; exit 1 }
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret.Secret)

$connectionId = $null
try {
    # --- 2. Connexion vers la cible, mot de passe injecté, session enregistrée ---
    $body = @{
        parentIdentifier = 'ROOT'; name = "$Target - $ticket"; protocol = $t.Protocol
        parameters = @{
            hostname = $t.Hostname; port = "$($t.Port)"; domain = $t.Domain
            username = $secret.SamAccountName; password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
            security = 'nla'; 'ignore-cert' = 'true'
            'recording-path' = '${HISTORY_PATH}/${HISTORY_UUID}'; 'create-recording-path' = 'true'
            'recording-include-keys' = 'true'
        }
        attributes = @{ 'max-connections' = '1'; 'max-connections-per-user' = '1' }
    }
    $conn = Invoke-Bastion $g Post 'connections' $body
    $connectionId = $conn.identifier
    $body = $null

    # --- 3. Droit de lecture pour la seule personne autorisée ---
    Invoke-Bastion $g Patch "users/$([Uri]::EscapeDataString($User))/permissions" @(
        @{ op = 'add'; path = "/connectionPermissions/$connectionId"; value = 'READ' }) | Out-Null
}
catch {
    if ($connectionId) { try { Invoke-Bastion $g Delete "connections/$connectionId" | Out-Null } catch { Write-Verbose "Connexion $connectionId déjà absente" } }
    Write-Host "Session non accordée : $($_.Exception.Message)" -ForegroundColor Red; exit 1
}
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr); $secret.Secret.Dispose() }

# --- 4. Registre ---
$ledger = @(if (Test-Path $LedgerCsv) { Import-Csv $LedgerCsv })
$ledger += [PSCustomObject][ordered]@{
    Ticket = $ticket; User = $User; Target = $Target; Account = $secret.SamAccountName
    GrantedAt = $now.ToString('yyyy-MM-dd HH:mm:ss'); ExpiresAt = $expires.ToString('yyyy-MM-dd HH:mm:ss')
    Reason = $Reason; ApprovedBy = $ApprovedBy; GrantedBy = $grantedBy; ConnectionId = $connectionId
    Status = 'Active'; RevokedAt = ''; PasswordRotated = ''
}
try {
    $ledger | Export-Csv $LedgerCsv -NoTypeInformation -Encoding $csvEncoding
} catch {
    # Une session absente du registre ne serait jamais fermée : on retire la connexion.
    try { Invoke-Bastion $g Delete "connections/$connectionId" | Out-Null } catch { Write-Verbose "Connexion $connectionId déjà absente" }
    Write-Host "Session non accordée : registre non écrit ($($_.Exception.Message)), connexion retirée" -ForegroundColor Red; exit 1
}

Write-Host "=== Session accordée : $ticket ===" -ForegroundColor Green
Write-Host "  $User -> $Target ($($secret.SamAccountName), mot de passe injecté, jamais montré), jusqu'à $($expires.ToString('HH:mm'))"
Write-Host "  Connexion « $Target - $ticket » visible dans $BastionUrl ; session enregistrée."
