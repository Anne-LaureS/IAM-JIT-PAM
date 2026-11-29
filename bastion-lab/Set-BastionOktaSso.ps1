<#
.SYNOPSIS
    Branche la connexion au bastion Guacamole sur Okta (SAML 2.0), sous la politique Okta « deux
    facteurs », et crée l'utilisateur Guacamole correspondant.

.DESCRIPTION
    Rejouable. SAML et non OpenID Connect : l'extension OpenID de Guacamole (1.5 comme 1.6) n'envoie
    pas le paramètre « state », qu'Okta exige ; l'extension SAML n'a pas cette limite.

    Okta (jeton d'API, jamais affiché) : application SAML « Lab - Bastion », réponse et assertion
    signées, adresse de retour <bastion>/api/ext/saml/callback, identifiant de la personne
    (NameID) = identifiant Okta de l'utilisateur, pas son adresse ; assignée à l'utilisateur du
    jeton, politique -OktaPolicyName.
    Bastion : métadonnées SAML d'Okta enregistrées dans okta-idp-metadata.xml (données publiques),
    .env.okta, redémarrage de Guacamole avec docker-compose.okta.yml ; utilisateur Guacamole nommé
    d'après l'identifiant Okta, sans mot de passe connu ni droit d'administration : ses connexions
    vers les serveurs lui sont accordées au cas par cas par Grant-BastionSession.ps1.

.EXAMPLE
    .\Set-BastionOktaSso.ps1 -OktaDomain integrator-1234567.okta.com
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$OktaDomain,
    [string]$OktaTokenPath = (Join-Path $env:USERPROFILE '.okta-lab-token'),
    [string]$OktaPolicyName = 'Lab - MFA obligatoire',
    [string]$OktaAppLabel = 'Lab - Bastion',
    [string]$BastionUrl = 'http://localhost:8085/guacamole'
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
. (Join-Path $PSScriptRoot 'BastionLab.ps1')
$h = @{ Authorization = "SSWS $((Get-Content $OktaTokenPath -Raw).Trim())"; Accept = 'application/json'; 'Content-Type' = 'application/json' }
function Invoke-Okta([string]$Uri, [string]$Method = 'Get', $Body, [string]$Accept) {
    $p = @{ Headers = $h.Clone(); Uri = $Uri; Method = $Method }
    if ($Accept) { $p.Headers.Accept = $Accept }
    if ($null -ne $Body) { $p.Body = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 10)) }
    $r = Invoke-RestMethod @p; if ($r -is [array]) { foreach ($x in $r) { $x } } elseif ($null -ne $r) { $r }
}
$api = "https://$OktaDomain/api/v1"
$acs = "$BastionUrl/api/ext/saml/callback"
$entityId = $BastionUrl

# --- Okta : application SAML ---
$me = Invoke-Okta "$api/users/me"
$app = @(Invoke-Okta "$api/apps?limit=200") | Where-Object label -eq $OktaAppLabel | Select-Object -First 1
if ($app -and $app.signOnMode -ne 'SAML_2_0') {
    # Application d'un autre type (OIDC) sous le même nom : retirée.
    $null = Invoke-Okta "$api/apps/$($app.id)/lifecycle/deactivate" 'Post'
    $null = Invoke-Okta "$api/apps/$($app.id)" 'Delete'
    Write-Host "Okta : ancienne application $($app.signOnMode) « $OktaAppLabel » supprimée" -ForegroundColor Yellow
    $app = $null
}
if (-not $app) {
    $app = Invoke-Okta "$api/apps" 'Post' @{
        label = $OktaAppLabel; signOnMode = 'SAML_2_0'
        visibility = @{ autoSubmitToolbar = $false; hide = @{ iOS = $false; web = $false } }
        settings = @{ signOn = @{
            ssoAcsUrl = $acs; recipient = $acs; destination = $acs; audience = $entityId
            idpIssuer = 'http://www.okta.com/${org.externalKey}'
            subjectNameIdTemplate = '${user.getInternalProperty("id")}'
            subjectNameIdFormat = 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified'
            responseSigned = $true; assertionSigned = $true; signatureAlgorithm = 'RSA_SHA256'; digestAlgorithm = 'SHA256'
            honorForceAuthn = $true; authnContextClassRef = 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport'
            attributeStatements = @()
        } } }
    Write-Host "Okta : application SAML « $OktaAppLabel » créée" -ForegroundColor Green
} else { Write-Host "Okta : application SAML « $OktaAppLabel » déjà présente" -ForegroundColor DarkGray }
if (-not (@(Invoke-Okta "$api/apps/$($app.id)/users") | Where-Object id -eq $me.id)) {
    $null = Invoke-Okta "$api/apps/$($app.id)/users" 'Post' @{ id = $me.id; scope = 'USER' }
}
$policy = @(Invoke-Okta "$api/policies?type=ACCESS_POLICY") | Where-Object name -eq $OktaPolicyName | Select-Object -First 1
if (-not $policy) { throw "Politique Okta introuvable : $OktaPolicyName" }
$null = Invoke-Okta "$api/apps/$($app.id)/policies/$($policy.id)" 'Put'
Write-Host "Okta : assignée, politique « $OktaPolicyName »" -ForegroundColor Green

# --- Bastion ---
$metadata = Invoke-WebRequest -UseBasicParsing -Headers @{ Authorization = $h.Authorization; Accept = 'application/xml' } "$api/apps/$($app.id)/sso/saml/metadata"
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'okta-idp-metadata.xml'), [string]$metadata.Content, (New-Object Text.UTF8Encoding $false))
"SAML_IDP_METADATA_URL=file:///etc/guacamole-saml/okta-idp-metadata.xml`nSAML_ENTITY_ID=$entityId`nSAML_CALLBACK_URL=$BastionUrl" |
    Set-Content (Join-Path $PSScriptRoot '.env.okta') -NoNewline -Encoding ascii
& (Join-Path $PSScriptRoot 'Invoke-BastionLab.ps1') -Action Up | Out-Null
Write-Host "Bastion : connexion SAML Okta activée" -ForegroundColor Green

$g = Connect-Bastion -BastionUrl $BastionUrl
if (-not (Get-BastionUser $g $me.id)) {
    $pw = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($pw)
    Invoke-Bastion $g Post 'users' @{ username = $me.id; password = [Convert]::ToBase64String($pw)
        attributes = @{ 'guac-full-name' = 'Admin IAM (Okta)'; disabled = ''; expired = '' } } | Out-Null
    Write-Host "Bastion : utilisateur Okta créé (aucun droit tant qu'aucune session n'est accordée)" -ForegroundColor Green
} else { Write-Host "Bastion : utilisateur Okta déjà présent" -ForegroundColor DarkGray }
Write-Host "`nConnexion : $BastionUrl/api/ext/saml/login (Okta, deux facteurs)" -ForegroundColor Cyan
