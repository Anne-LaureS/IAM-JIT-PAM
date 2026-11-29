<#
.SYNOPSIS
    Génère un nouveau mot de passe, le pose réellement sur le compte AD associé, et met à jour
    le coffre-fort — la rotation qui referme la boucle après un checkout.

.DESCRIPTION
    Contrairement à un simple renouvellement côté coffre-fort, ce script change réellement le
    mot de passe du compte AD associé au secret (`Set-ADAccountPassword -Reset`) avant de
    chiffrer et stocker la nouvelle valeur — l'ancien mot de passe cesse de fonctionner
    immédiatement, ce n'est pas juste une mise à jour de registre.

.PARAMETER SecretName
    Identifiant du secret à faire tourner.

.PARAMETER Server
    Contrôleur de domaine cible. DC1.society.local par défaut.

.PARAMETER Credential
    Identifiants admin pour le bind AD. Si omis, demandés interactivement.

.PARAMETER VaultJson
    Fichier du coffre-fort. Vault.json par défaut.

.PARAMETER KeyFile
    Fichier de la clé de chiffrement AES-256. vault.key par défaut.

.EXAMPLE
    .\Rotate-VaultSecret.ps1 -SecretName "svc-vault-test"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$SecretName,

    [string]$Server = "DC1.society.local",

    [System.Management.Automation.PSCredential]$Credential,

    [string]$VaultJson = "Vault.json",

    [string]$KeyFile = "vault.key"
)

function Get-SecureRandomIndex([int]$Maximum) {
    # Tirage uniforme dans [0, Maximum) par le générateur cryptographique du système : Get-Random
    # (System.Random) est prévisible et ne convient pas à un mot de passe d'administration.
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes = New-Object byte[] 4
        $limit = [uint32]::MaxValue - ([uint32]::MaxValue % [uint32]$Maximum)   # sans biais de modulo
        do { $rng.GetBytes($bytes); $value = [BitConverter]::ToUInt32($bytes, 0) } while ($value -ge $limit)
        [int]($value % [uint32]$Maximum)
    } finally { $rng.Dispose() }
}

function New-RandomPassword {
    # 20 caractères, les 4 catégories toujours présentes (complexité AD par défaut respectée).
    $upper   = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
    $lower   = 'abcdefghijkmnpqrstuvwxyz'
    $digits  = '23456789'
    $special = '!@#$%^&*-_+='
    $all = $upper + $lower + $digits + $special
    $chars = [System.Collections.Generic.List[char]]::new()
    foreach ($set in $upper, $lower, $digits, $special) { $chars.Add($set[(Get-SecureRandomIndex $set.Length)]) }
    while ($chars.Count -lt 20) { $chars.Add($all[(Get-SecureRandomIndex $all.Length)]) }
    # Mélange de Fisher-Yates : les 4 caractères imposés ne restent pas en tête.
    for ($i = $chars.Count - 1; $i -gt 0; $i--) {
        $j = Get-SecureRandomIndex ($i + 1)
        $tmp = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $tmp
    }
    # Construit directement en SecureString : le mot de passe n'existe jamais en chaîne simple.
    $secure = New-Object System.Security.SecureString
    foreach ($c in $chars) { $secure.AppendChar($c) }
    $chars.Clear()
    $secure.MakeReadOnly()
    $secure
}

# -Encoding UTF8 ajoute le BOM sous Windows PowerShell 5.1 mais pas sous PowerShell 7+, où
# Excel (locale FR) lit alors les accents comme du Windows-1252 et les corrompt. On force le
# BOM sur les deux versions — et "utf8BOM" n'existe même pas comme valeur valide pour -Encoding
# sous Windows PowerShell 5.1, il faut donc bien passer par cette variable, pas la coder en dur.
$fileEncoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }

$result = [PSCustomObject]@{
    SecretName     = $SecretName
    SamAccountName = ""
    LastRotated    = ""
    Status         = "Failed"
    Error          = ""
}

try {
    if (-not (Test-Path $KeyFile)) { throw "Clé de coffre-fort introuvable : $KeyFile" }
    if (-not (Test-Path $VaultJson)) { throw "Coffre-fort introuvable : $VaultJson" }

    $keyBytes = [System.IO.File]::ReadAllBytes((Resolve-Path $KeyFile))
    $vaultEntries = @(Get-Content $VaultJson -Raw | ConvertFrom-Json | ForEach-Object { $_ })
    $entry = $vaultEntries | Where-Object { $_.SecretName -eq $SecretName } | Select-Object -First 1
    if (-not $entry) { throw "Secret introuvable dans le coffre-fort : $SecretName" }

    $result.SamAccountName = $entry.SamAccountName

    if (-not $Credential) {
        $Credential = Get-Credential -Message "Identifiants pour le bind sur $Server"
    }

    $newPasswordSecure = New-RandomPassword

    # Chiffré AVANT le changement dans l'annuaire : un échec ici ne laisse pas un compte dont le
    # nouveau mot de passe n'aurait été stocké nulle part.
    $encrypted = ConvertFrom-SecureString -SecureString $newPasswordSecure -Key $keyBytes -ErrorAction Stop

    Set-ADAccountPassword -Identity $entry.SamAccountName -NewPassword $newPasswordSecure -Reset -Server $Server -Credential $Credential -ErrorAction Stop
    $now = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $entry.EncryptedSecret = $encrypted
    $entry.LastRotated = $now

    ConvertTo-Json -InputObject @($vaultEntries) -Depth 5 | Out-File $VaultJson -Encoding $fileEncoding

    $result.LastRotated = $now
    $result.Status = "Success"
    Write-Host "=== Secret $SecretName tourné : mot de passe de $($entry.SamAccountName) changé côté AD et coffre-fort mis à jour ===" -ForegroundColor Green
}
catch {
    $result.Error = $_.Exception.Message
    Write-Host "ERREUR Rotate-VaultSecret $SecretName : $($_.Exception.Message)" -ForegroundColor Red
}

$result
