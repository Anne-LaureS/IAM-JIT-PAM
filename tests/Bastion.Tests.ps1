# Bastion : politique d'attribution des sessions, injection du secret, fermeture et rotation, contrôle
# des sessions. Les scripts sont copiés dans un dossier de test, à côté d'un BastionLab.ps1 simulé qui
# remplace l'API de Guacamole et consigne chaque appel ; l'annuaire est simulé comme dans les autres tests.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $Root = $script:RepoRoot
    Install-AdDouble
    $cred = New-TestCredential

    function New-BastionSandbox {
        $pam = Join-Path $TestDrive ([guid]::NewGuid())
        $lab = Join-Path $pam 'bastion-lab'
        New-Item -ItemType Directory $lab -Force | Out-Null
        foreach ($f in 'Add-VaultSecret.ps1', 'Get-VaultSecret.ps1', 'Rotate-VaultSecret.ps1') { Copy-Item "$Root\$f" $pam }
        foreach ($f in 'Grant-BastionSession.ps1', 'Revoke-ExpiredBastionSessions.ps1', 'Test-BastionSessions.ps1', 'bastion-policy.json') { Copy-Item "$Root\bastion-lab\$f" $lab }
        Set-Content "$lab\BastionLab.ps1" -Encoding UTF8 -Value @'
function Connect-Bastion { param($BastionUrl) [PSCustomObject]@{ Url = $BastionUrl; Token = 'jeton-de-test'; DataSource = 'postgresql' } }
function Invoke-Bastion {
    param($Session, [string]$Method, [string]$Path, $Body, [switch]$Raw)
    $global:Guac.Calls.Add([PSCustomObject]@{ Method = $Method; Path = $Path; Body = $Body })
    if ($global:Guac.FailOn -and "$Method $Path" -like $global:Guac.FailOn) { throw "Erreur simulée de l'API : $Method $Path" }
    switch -Wildcard ("$Method $Path") {
        'Post connections'        { return [PSCustomObject]@{ identifier = '42' } }
        'Get activeConnections'   { return $global:Guac.Active }
        'Get history/connections' { return $global:Guac.History }
        default                   { return $null }
    }
}
function Get-BastionUser { param($Session, [string]$Username) if ($Username -in $global:Guac.Users) { [PSCustomObject]@{ username = $Username } } }
'@
        $global:Guac = [PSCustomObject]@{
            Calls = [System.Collections.Generic.List[object]]::new(); FailOn = $null
            Users = @('admin-iam'); Active = [PSCustomObject]@{}; History = @()
        }
        Push-Location $pam
        Invoke-Script "$pam\Add-VaultSecret.ps1" @{ SecretName = 'adm-bastion-dc'; SamAccountName = 'adm-bastion-dc'
            Password = (ConvertTo-SecureString 'Mot-De-Passe-Coffre-1!' -AsPlainText -Force) } | Out-Null
        Pop-Location
        [PSCustomObject]@{ Pam = $pam; Lab = $lab; Ledger = "$lab\Bastion_Session_Ledger.csv" }
    }
}

AfterAll { Remove-AdDouble }

Describe 'Attribution d''une session (Grant-BastionSession)' {
    BeforeEach {
        $sb = New-BastionSandbox
        $grant = @{ User = 'admin-iam'; Target = 'DC1'; DurationMinutes = 45; Reason = 'Vérification des GPO'; ApprovedBy = 'kdupuis' }
    }

    It 'refuse <Case>, sans appeler le bastion ni le coffre' -ForEach @(
        @{ Case = 'une cible inconnue'; P = @{ Target = 'DC9' } }
        @{ Case = 'une durée nulle'; P = @{ DurationMinutes = 0 } }
        @{ Case = 'une durée au-delà du maximum (60 min)'; P = @{ DurationMinutes = 61 } }
        @{ Case = 'une demande sans approbateur'; P = @{ ApprovedBy = '' } }
        @{ Case = 'l''auto-approbation'; P = @{ ApprovedBy = 'admin-iam' } }
        @{ Case = 'un motif vide'; P = @{ Reason = '   ' } }
    ) {
        foreach ($k in $P.Keys) { $grant[$k] = $P[$k] }
        (Invoke-Script "$($sb.Lab)\Grant-BastionSession.ps1" $grant).ExitCode | Should -Be 1
        $global:Guac.Calls.Count | Should -Be 0
        Test-Path "$($sb.Pam)\Vault_Checkout_Ledger.csv" | Should -BeFalse
        Test-Path $sb.Ledger | Should -BeFalse
    }

    It 'refuse l''approbation par la personne qui accorde la session' {
        $grant.ApprovedBy = $env:USERNAME
        (Invoke-Script "$($sb.Lab)\Grant-BastionSession.ps1" $grant).ExitCode | Should -Be 1
    }

    It 'refuse une personne inconnue du bastion' {
        $grant.User = 'inconnue'
        (Invoke-Script "$($sb.Lab)\Grant-BastionSession.ps1" $grant).ExitCode | Should -Be 1
        @($global:Guac.Calls | Where-Object Method -eq 'Post').Count | Should -Be 0
    }

    Context 'Session accordée' {
        BeforeEach {
            $run = Invoke-Script "$($sb.Lab)\Grant-BastionSession.ps1" $grant
            $post = $global:Guac.Calls | Where-Object { $_.Method -eq 'Post' -and $_.Path -eq 'connections' }
            $ledger = @(Import-Csv $sb.Ledger)
        }

        It 'aboutit' { $run.ExitCode | Should -Be 0 }

        It 'injecte le compte et le mot de passe du coffre, vers la cible de la politique' {
            $post.Body.parameters.username | Should -Be 'adm-bastion-dc'
            $post.Body.parameters.password | Should -BeExactly 'Mot-De-Passe-Coffre-1!'
            $post.Body.parameters.hostname | Should -Be '192.168.10.29'
            $post.Body.parameters.port | Should -Be '3389'
        }

        It 'enregistre la session (vidéo et frappes) et limite à une connexion simultanée' {
            $post.Body.parameters.'recording-path' | Should -Be '${HISTORY_PATH}/${HISTORY_UUID}'
            $post.Body.parameters.'recording-include-keys' | Should -Be 'true'
            $post.Body.attributes.'max-connections' | Should -Be '1'
        }

        It 'donne la connexion à la seule personne autorisée, en lecture' {
            $perm = @($global:Guac.Calls | Where-Object Method -eq 'Patch')
            $perm.Count | Should -Be 1
            $perm[0].Path | Should -Be 'users/admin-iam/permissions'
            $perm[0].Body[0].path | Should -Be '/connectionPermissions/42'
            $perm[0].Body[0].value | Should -Be 'READ'
        }

        It 'consigne la session au registre, avec son échéance' {
            $ledger.Count | Should -Be 1
            $ledger[0].Ticket | Should -Match '^BAST-\d{8}-\d{6}$'
            $ledger[0].ConnectionId | Should -Be '42'
            $ledger[0].Status | Should -Be 'Active'
            ([datetime]$ledger[0].ExpiresAt - [datetime]$ledger[0].GrantedAt).TotalMinutes | Should -Be 45
        }

        It 'consigne le retrait du secret avec le ticket comme motif' {
            $out = @(Import-Csv "$($sb.Pam)\Vault_Checkout_Ledger.csv")
            $out.Count | Should -Be 1
            $out[0].Reason | Should -BeLike "Session bastion $($ledger[0].Ticket) (DC1)*"
        }
    }

    It 'retire la connexion si le droit ne peut pas être donné' {
        $global:Guac.FailOn = 'Patch users/*'
        (Invoke-Script "$($sb.Lab)\Grant-BastionSession.ps1" $grant).ExitCode | Should -Be 1
        @($global:Guac.Calls | Where-Object { $_.Method -eq 'Delete' -and $_.Path -eq 'connections/42' }).Count | Should -Be 1
        Test-Path $sb.Ledger | Should -BeFalse
    }

    It 'retire la connexion si le registre ne peut pas être écrit' {
        $grant.LedgerCsv = Join-Path $sb.Lab 'dossier-absent\registre.csv'
        (Invoke-Script "$($sb.Lab)\Grant-BastionSession.ps1" $grant).ExitCode | Should -Be 1
        @($global:Guac.Calls | Where-Object { $_.Method -eq 'Delete' -and $_.Path -eq 'connections/42' }).Count | Should -Be 1
    }
}

Describe 'Fermeture des sessions (Revoke-ExpiredBastionSessions)' {
    BeforeEach {
        $sb = New-BastionSandbox
        $global:Ad.FailPassword = $false; $global:Ad.Passwords.Clear(); $global:Ad.Calls.Clear()
        $fmt = 'yyyy-MM-dd HH:mm:ss'; $now = Get-Date
        function New-Row($ticket, $conn, $start, $end) {
            [PSCustomObject][ordered]@{ Ticket = $ticket; User = 'admin-iam'; Target = 'DC1'; Account = 'adm-bastion-dc'
                GrantedAt = $start.ToString($fmt); ExpiresAt = $end.ToString($fmt); Reason = 'r'; ApprovedBy = 'kdupuis'
                GrantedBy = 'x'; ConnectionId = $conn; Status = 'Active'; RevokedAt = ''; PasswordRotated = '' }
        }
        @( (New-Row 'BAST-ECHUE' '42' $now.AddMinutes(-70) $now.AddMinutes(-10)),
           (New-Row 'BAST-EN-COURS' '43' $now.AddMinutes(-5) $now.AddMinutes(40)) ) |
            Export-Csv $sb.Ledger -NoTypeInformation -Encoding UTF8
        $global:Guac.Active = [PSCustomObject]@{ 'live-1' = [PSCustomObject]@{ identifier = 'live-1'; connectionIdentifier = '42' } }
        function Get-Row($ticket) { Import-Csv $sb.Ledger | Where-Object Ticket -eq $ticket }
        $revoke = @{ Credential = $cred }
    }

    It 'coupe la session en cours, supprime la connexion et change le mot de passe injecté' {
        (Invoke-Script "$($sb.Lab)\Revoke-ExpiredBastionSessions.ps1" $revoke).ExitCode | Should -Be 0
        $paths = @($global:Guac.Calls | ForEach-Object { "$($_.Method) $($_.Path)" })
        $paths | Should -Contain 'Patch activeConnections'
        $paths | Should -Contain 'Delete connections/42'
        $global:Ad.Passwords['adm-bastion-dc'] | Should -Not -BeNullOrEmpty
        $global:Ad.Passwords['adm-bastion-dc'] | Should -Not -Be 'Mot-De-Passe-Coffre-1!'
        (Get-Row 'BAST-ECHUE').Status | Should -Be 'Expired'
        (Get-Row 'BAST-ECHUE').PasswordRotated | Should -Be 'Oui'
    }

    It 'ne touche pas à une session pas encore échue' {
        Invoke-Script "$($sb.Lab)\Revoke-ExpiredBastionSessions.ps1" $revoke | Out-Null
        (Get-Row 'BAST-EN-COURS').Status | Should -Be 'Active'
        @($global:Guac.Calls | Where-Object Path -eq 'connections/43').Count | Should -Be 0
    }

    It 'ferme un ticket avant l''échéance avec -Ticket (« Revoked »)' {
        $revoke.Ticket = 'BAST-EN-COURS'
        (Invoke-Script "$($sb.Lab)\Revoke-ExpiredBastionSessions.ps1" $revoke).ExitCode | Should -Be 0
        (Get-Row 'BAST-EN-COURS').Status | Should -Be 'Revoked'
        (Get-Row 'BAST-ECHUE').Status | Should -Be 'Active' -Because '-Ticket ne ferme que le ticket demandé'
    }

    It 'garde la rotation en attente si l''annuaire la refuse, et la retente au passage suivant' {
        $global:Ad.FailPassword = $true
        (Invoke-Script "$($sb.Lab)\Revoke-ExpiredBastionSessions.ps1" $revoke).ExitCode | Should -Be 1
        (Get-Row 'BAST-ECHUE').Status | Should -Be 'RotationPending'
        (Get-Row 'BAST-ECHUE').PasswordRotated | Should -BeLike 'Non : *'
        $global:Ad.FailPassword = $false
        (Invoke-Script "$($sb.Lab)\Revoke-ExpiredBastionSessions.ps1" $revoke).ExitCode | Should -Be 0
        (Get-Row 'BAST-ECHUE').Status | Should -Be 'Expired'
        (Get-Row 'BAST-ECHUE').PasswordRotated | Should -Be 'Oui'
    }

    It 'garde « Revoked » pour un ticket fermé avant l''échéance dont la rotation a dû être retentée' {
        $global:Ad.FailPassword = $true; $revoke.Ticket = 'BAST-EN-COURS'
        Invoke-Script "$($sb.Lab)\Revoke-ExpiredBastionSessions.ps1" $revoke | Out-Null
        (Get-Row 'BAST-EN-COURS').Status | Should -Be 'RotationPending'
        $global:Ad.FailPassword = $false; $revoke.Remove('Ticket')
        Invoke-Script "$($sb.Lab)\Revoke-ExpiredBastionSessions.ps1" $revoke | Out-Null
        (Get-Row 'BAST-EN-COURS').Status | Should -Be 'Revoked'
    }
}

Describe 'Contrôle des sessions (Test-BastionSessions)' {
    BeforeAll {
        $sb = New-BastionSandbox
        $day = [datetime]'2026-11-28'
        [PSCustomObject][ordered]@{ Ticket = 'BAST-20261128-100000'; User = 'admin-iam'; Target = 'DC1'; Account = 'adm-bastion-dc'
            GrantedAt = '2026-11-28 10:00:00'; ExpiresAt = '2026-11-28 11:00:00'; Reason = 'GPO'; ApprovedBy = 'kdupuis'
            GrantedBy = 'x'; ConnectionId = '42'; Status = 'Expired'; RevokedAt = ''; PasswordRotated = 'Oui' } |
            Export-Csv $sb.Ledger -NoTypeInformation -Encoding UTF8
        New-Item -ItemType Directory "$($sb.Lab)\recordings\u-ok", "$($sb.Lab)\recordings\u-out" -Force | Out-Null
        function Ms([datetime]$t) { ([DateTimeOffset]$t).ToUnixTimeMilliseconds() }
        function Session($name, $user, $start, $uuid) {
            [PSCustomObject]@{ connectionName = $name; username = $user; uuid = $uuid
                startDate = Ms $day.Add($start); endDate = Ms $day.Add($start).AddMinutes(10) }
        }
        $global:Guac.History = @(
            Session 'DC1 - BAST-20261128-100000' 'admin-iam' '10:05' 'u-ok'
            Session 'DC1 - BAST-20261128-100000' 'admin-iam' '10:30' 'u-absent'
            Session 'DC1 - BAST-20261128-100000' 'admin-iam' '11:30' 'u-out'
            Session 'DC1 - BAST-20261128-100000' 'autre' '10:10' 'u-ok'
            Session 'DC1 - BAST-20261128-100000' 'guacadmin' '10:15' 'u-ok'
            Session 'DC1 - permanente' 'admin-iam' '10:20' 'u-ok'
        )
        $global:RdpLogons = @(
            [PSCustomObject]@{ Time = $day.AddMinutes(606); Account = 'adm-bastion-dc'; Source = '192.168.10.1' }
            [PSCustomObject]@{ Time = $day.AddMinutes(624); Account = 'adm-mfabre'; Source = '192.168.10.50' }
        )
        # Lecture du journal Sécurité de DC1, simulée le temps du contrôle.
        function global:Invoke-Command { param($ComputerName, $Credential, $ArgumentList, $ScriptBlock) $global:RdpLogons }
        try {
            Invoke-Script "$($sb.Lab)\Test-BastionSessions.ps1" @{ CheckDirectRdp = $true; Credential = $cred } | Out-Null
        } finally { Remove-Item function:global:Invoke-Command }
        $audit = @(Import-Csv "$($sb.Lab)\Bastion_Session_Audit.csv")
        function Get-Audit($user, $start) { $audit | Where-Object { $_.User -eq $user -and $_.Start -like "2026-11-28 $start*" } }
    }

    It 'Conforme : sous ticket valide, dans la période, enregistrée' { (Get-Audit 'admin-iam' '10:05').Status | Should -Be 'Conforme' }
    It 'Sans enregistrement : ticket valide mais aucune vidéo' { (Get-Audit 'admin-iam' '10:30').Status | Should -Be 'Sans enregistrement' }
    It 'Hors ticket : session après l''échéance du ticket' { (Get-Audit 'admin-iam' '11:30').Status | Should -Be 'Hors ticket' }
    It 'Hors ticket : ticket utilisé par une autre personne' { (Get-Audit 'autre' '10:10').Status | Should -Be 'Hors ticket' }
    It 'Hors ticket : connexion sans ticket' { (Get-Audit 'admin-iam' '10:20').Status | Should -Be 'Hors ticket' }
    It 'Accès de secours : compte local guacadmin' { (Get-Audit 'guacadmin' '10:15').Status | Should -Be 'Accès de secours' }
    It 'DC : le compte du bastion est attendu' { (Get-Audit 'adm-bastion-dc' '10:06').Status | Should -Be 'Compte du bastion' }
    It 'DC : un compte humain en RDP direct est signalé' { (Get-Audit 'adm-mfabre' '10:24').Status | Should -Be 'RDP hors bastion' }
}
