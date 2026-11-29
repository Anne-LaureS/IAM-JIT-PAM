<#
.SYNOPSIS
    Démarre, arrête ou réinitialise le bastion Guacamole du lab.

.DESCRIPTION
    Up      Au premier lancement : génère .env (mot de passe de la base, mot de passe du compte local
            guacadmin), génère le schéma de la base depuis l'image Guacamole, démarre les conteneurs,
            puis remplace le mot de passe par défaut de guacadmin. Ensuite : démarre simplement.
            Ajoute la connexion par Okta si .env.okta existe (Set-BastionOktaSso.ps1).
    Stop    Arrête les conteneurs, garde la base et les enregistrements.
    Clean   Supprime conteneurs, base, .env, .env.okta, schéma généré et enregistrements (confirmation).
    Status  État des conteneurs.

    Aucun secret n'est affiché : guacadmin, compte local de secours, se retrouve dans .env.

.EXAMPLE
    .\Invoke-BastionLab.ps1 -Action Up
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Up', 'Stop', 'Clean', 'Status')]
    [string]$Action
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$envFile = Join-Path $PSScriptRoot '.env'
$oktaEnv = Join-Path $PSScriptRoot '.env.okta'
$baseUrl = 'http://localhost:8085/guacamole'

function New-Secret([int]$Length = 24) {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
    $bytes = New-Object byte[] $Length
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
}
function Get-EnvValue([string]$Name) {
    if (-not (Test-Path $envFile)) { return $null }
    $line = Get-Content $envFile | Where-Object { $_ -match "^$Name=" } | Select-Object -First 1
    if ($line) { $line.Substring($Name.Length + 1) }
}
function Invoke-Compose([string[]]$ComposeArgs) {
    $files = @('-f', 'docker-compose.yml')
    if (Test-Path $oktaEnv) { $files += @('-f', 'docker-compose.okta.yml', '--env-file', '.env', '--env-file', '.env.okta') }
    & docker compose @files @ComposeArgs
    if ($LASTEXITCODE) { throw "docker compose $($ComposeArgs -join ' ') : code $LASTEXITCODE" }
}

switch ($Action) {
    'Up' {
        $firstRun = -not (Test-Path $envFile)
        if ($firstRun) {
            if (docker volume ls -q --filter name=bastion-lab_bastion_db) { throw "Volume de base présent sans .env : lancer -Action Clean avant." }
            "DB_PASSWORD=$(New-Secret)`nGUACADMIN_PASSWORD=$(New-Secret)" | Set-Content $envFile -NoNewline -Encoding ascii
            Write-Host ".env créé (secrets générés, non affichés)" -ForegroundColor Green
        }
        New-Item -ItemType Directory -Force (Join-Path $PSScriptRoot 'initdb'), (Join-Path $PSScriptRoot 'recordings') | Out-Null
        $schema = Join-Path $PSScriptRoot 'initdb\001-schema.sql'
        if (-not (Test-Path $schema)) {
            $sql = docker run --rm guacamole/guacamole:1.5.5 /opt/guacamole/bin/initdb.sh --postgresql
            if ($LASTEXITCODE -or -not $sql) { throw 'Génération du schéma Guacamole impossible' }
            [IO.File]::WriteAllText($schema, ($sql -join "`n") + "`n", (New-Object Text.UTF8Encoding $false))
            Write-Host 'Schéma Guacamole généré' -ForegroundColor Green
        }
        Invoke-Compose @('up', '-d')
        Write-Host 'Attente de Guacamole...' -ForegroundColor DarkGray
        $deadline = (Get-Date).AddMinutes(3)
        do { Start-Sleep 5; try { $ok = (Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/" -TimeoutSec 5).StatusCode -eq 200 } catch { $ok = $false } } while (-not $ok -and (Get-Date) -lt $deadline)
        if (-not $ok) { throw "Guacamole ne répond pas sur $baseUrl" }
        # Le schéma crée guacadmin / guacadmin : tant que ce mot de passe par défaut fonctionne, on le
        # remplace (test à chaque démarrage, pas seulement au premier : un premier lancement interrompu
        # ne doit pas le laisser en place).
        $tok = $null
        try { $tok = Invoke-RestMethod -Method Post "$baseUrl/api/tokens" -Body @{ username = 'guacadmin'; password = 'guacadmin' } } catch { Write-Verbose 'Mot de passe par défaut déjà remplacé' }
        if ($tok) {
            $body = @{ oldPassword = 'guacadmin'; newPassword = (Get-EnvValue 'GUACADMIN_PASSWORD') } | ConvertTo-Json
            Invoke-RestMethod -Method Put "$baseUrl/api/session/data/$($tok.dataSource)/users/guacadmin/password?token=$($tok.authToken)" -ContentType 'application/json' -Body $body | Out-Null
            Write-Host 'Mot de passe par défaut de guacadmin remplacé (voir .env)' -ForegroundColor Green
        }
        Write-Host "Bastion prêt : $baseUrl" -ForegroundColor Cyan
    }
    'Stop'   { Invoke-Compose @('stop'); Write-Host 'Bastion arrêté (base et enregistrements conservés)' -ForegroundColor Green }
    'Status' { Invoke-Compose @('ps') }
    'Clean'  {
        $answer = Read-Host 'Supprimer la base, les enregistrements et les secrets du bastion ? (oui/non)'
        if ($answer -ne 'oui') { Write-Host 'Abandon.'; return }
        Invoke-Compose @('down', '-v')
        Remove-Item -Recurse -Force $envFile, $oktaEnv, (Join-Path $PSScriptRoot 'initdb'), (Join-Path $PSScriptRoot 'recordings') -ErrorAction SilentlyContinue
        Write-Host 'Bastion réinitialisé' -ForegroundColor Green
    }
}
