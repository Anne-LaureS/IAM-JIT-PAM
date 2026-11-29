# Fonctions communes aux scripts du bastion : appels à l'API REST de Guacamole avec le compte local
# guacadmin (mot de passe lu dans .env, jamais affiché). À charger par « . .\BastionLab.ps1 ».

function Connect-Bastion {
    param([string]$BastionUrl = 'http://localhost:8085/guacamole', [string]$EnvFile)
    if (-not $EnvFile) { $EnvFile = Join-Path $PSScriptRoot '.env' }
    if (-not (Test-Path $EnvFile)) { throw "Secrets du bastion introuvables ($EnvFile) : lancer Invoke-BastionLab.ps1 -Action Up" }
    $line = Get-Content $EnvFile | Where-Object { $_ -match '^GUACADMIN_PASSWORD=' } | Select-Object -First 1
    $tok = Invoke-RestMethod -Method Post "$BastionUrl/api/tokens" -Body @{ username = 'guacadmin'; password = $line.Substring(19) }
    [PSCustomObject]@{ Url = $BastionUrl; Token = $tok.authToken; DataSource = 'postgresql' }
}

function Invoke-Bastion {
    # Appel REST relatif à /api/session/data/<source>/ ; -Raw : chemin relatif à /api/.
    param($Session, [string]$Method, [string]$Path, $Body, [switch]$Raw)
    $base = if ($Raw) { "$($Session.Url)/api/$Path" } else { "$($Session.Url)/api/session/data/$($Session.DataSource)/$Path" }
    $sep = if ($base.Contains('?')) { '&' } else { '?' }
    $p = @{ Method = $Method; Uri = "$base${sep}token=$($Session.Token)" }
    if ($null -ne $Body) { $p.ContentType = 'application/json; charset=utf-8'; $p.Body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Body -Depth 10)) }
    Invoke-RestMethod @p
}

function Get-BastionUser {
    param($Session, [string]$Username)
    try { Invoke-Bastion $Session Get "users/$([Uri]::EscapeDataString($Username))" } catch { $null }
}

function Get-BastionConnections {
    # Liste à plat des connexions : { identifier, name, protocol, ... }
    param($Session)
    $r = Invoke-Bastion $Session Get 'connections'
    if ($r) { $r.PSObject.Properties | ForEach-Object { $_.Value } }
}
