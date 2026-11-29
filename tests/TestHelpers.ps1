# Fonctions communes aux tests (chargées par BeforeAll).
#
# Les scripts appellent l'annuaire (module ActiveDirectory) et l'API du bastion, absents de GitHub
# Actions. Les tests les remplacent par des doublures qui consignent chaque appel : on vérifie ce que
# le script aurait fait dans l'annuaire, et ce qu'il fait quand l'annuaire refuse ou ne répond pas.
# Une fonction l'emporte sur une commande de même nom : la doublure est appelée à la place.

$script:RepoRoot = Split-Path $PSScriptRoot -Parent

function Get-RowSet {
    # Contenu d'un CSV sous forme d'ensemble de lignes, indépendant de l'ordre (le tri des chaînes
    # diffère entre Windows PowerShell 5.1 et PowerShell 7).
    param([string]$Path)
    $rows = @(Import-Csv $Path -Encoding UTF8 | ForEach-Object {
        (@($_.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" })) -join '|' })
    [string[]]$sorted = $rows
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    $sorted -join "`n"
}

function Invoke-Script {
    # Lance un script sans afficher sa sortie console ; renvoie son résultat et son code de sortie.
    param([string]$Path, [hashtable]$Parameters = @{})
    $global:LASTEXITCODE = 0
    $output = & $Path @Parameters 6> $null 3> $null
    [PSCustomObject]@{ Output = $output; ExitCode = $global:LASTEXITCODE }
}

function New-TestCredential([string]$UserName = 'SOCIETY\operateur') {
    New-Object System.Management.Automation.PSCredential($UserName, (ConvertTo-SecureString 'non-utilise' -AsPlainText -Force))
}

function ConvertFrom-SecureText([Security.SecureString]$Secure) {
    (New-Object System.Management.Automation.PSCredential('x', $Secure)).GetNetworkCredential().Password
}

if (-not ('ADIdentityNotFoundException' -as [type])) {
    # Même nom de type que l'exception du module ActiveDirectory : c'est ce nom que les scripts testent.
    Add-Type -TypeDefinition 'public class ADIdentityNotFoundException : System.Exception { public ADIdentityNotFoundException(string m) : base(m) { } }'
}

function Install-AdDouble {
    # Doublures des commandes AD. $global:Ad décrit l'annuaire simulé et reçoit les appels.
    $global:Ad = [PSCustomObject]@{
        Calls        = [System.Collections.Generic.List[object]]::new()
        Members      = @{}       # 'groupe' -> liste des comptes membres
        FailRemove   = $false    # Remove-ADPrincipalGroupMembership échoue
        FailLookup   = $null     # Get-ADGroup / Get-ADUser : $null, 'NotFound' ou 'Unavailable'
        FailPassword = $false    # Set-ADAccountPassword échoue
        Passwords    = @{}       # compte -> dernier mot de passe posé (en clair, pour vérification)
    }
    function global:Add-ADPrincipalGroupMembership {
        [CmdletBinding(SupportsShouldProcess)] param($Identity, $MemberOf, $Server, $Credential)
        $global:Ad.Calls.Add([PSCustomObject]@{ Command = 'Add'; Identity = $Identity; Group = $MemberOf })
        if (-not $global:Ad.Members[$MemberOf]) { $global:Ad.Members[$MemberOf] = [System.Collections.Generic.List[string]]::new() }
        $global:Ad.Members[$MemberOf].Add($Identity)
    }
    function global:Remove-ADPrincipalGroupMembership {
        [CmdletBinding(SupportsShouldProcess)] param($Identity, $MemberOf, $Server, $Credential)
        $global:Ad.Calls.Add([PSCustomObject]@{ Command = 'Remove'; Identity = $Identity; Group = $MemberOf })
        if ($global:Ad.FailRemove) { throw "Le serveur ne répond pas" }
        if ($global:Ad.Members[$MemberOf]) { [void]$global:Ad.Members[$MemberOf].Remove($Identity) }
    }
    function global:Get-ADGroup {
        [CmdletBinding()] param($Identity, $Server, $Credential)
        if ($global:Ad.FailLookup -eq 'Unavailable') { throw "Le serveur ne répond pas" }
        if ($global:Ad.FailLookup -eq 'NotFound') { throw (New-Object ADIdentityNotFoundException "Groupe introuvable : $Identity") }
        [PSCustomObject]@{ DistinguishedName = "CN=$Identity,OU=Groupes,DC=society,DC=local" }
    }
    function global:Get-ADUser {
        [CmdletBinding()] param($Identity, $Properties, $Server, $Credential)
        if ($global:Ad.FailLookup -eq 'Unavailable') { throw "Le serveur ne répond pas" }
        $groups = @($global:Ad.Members.Keys | Where-Object { $global:Ad.Members[$_] -contains $Identity } |
            ForEach-Object { "CN=$_,OU=Groupes,DC=society,DC=local" })
        [PSCustomObject]@{ SamAccountName = $Identity; MemberOf = $groups }
    }
    function global:Set-ADAccountPassword {
        [CmdletBinding(SupportsShouldProcess)] param($Identity, $NewPassword, [switch]$Reset, $Server, $Credential)
        $global:Ad.Calls.Add([PSCustomObject]@{ Command = 'SetPassword'; Identity = $Identity })
        if ($global:Ad.FailPassword) { throw "Accès refusé" }
        $global:Ad.Passwords[$Identity] = ConvertFrom-SecureText $NewPassword
    }
}

function Remove-AdDouble {
    foreach ($f in 'Add-ADPrincipalGroupMembership', 'Remove-ADPrincipalGroupMembership', 'Get-ADGroup', 'Get-ADUser', 'Set-ADAccountPassword') {
        Remove-Item "function:global:$f" -ErrorAction SilentlyContinue
    }
}
