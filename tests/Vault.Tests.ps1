# Coffre-fort : chiffrement, retrait tracé, rotation (annuaire simulé).

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $Root = $script:RepoRoot
    Install-AdDouble
}

AfterAll { Remove-AdDouble }

Describe 'Stockage et retrait d''un secret' {
    BeforeEach {
        $D = Join-Path $TestDrive ([guid]::NewGuid())
        New-Item -ItemType Directory $D | Out-Null
        Push-Location $D
        $pwd1 = ConvertTo-SecureString 'Secret-Initial-42!' -AsPlainText -Force
    }
    AfterEach { Pop-Location }

    It 'crée une clé AES-256 et ne stocke jamais le secret en clair' {
        $r = (Invoke-Script "$Root\Add-VaultSecret.ps1" @{ SecretName = 'svc-a'; SamAccountName = 'svc-a'; Password = $pwd1 }).Output
        $r.Status | Should -Be 'Success'
        (Get-Item vault.key).Length | Should -Be 32
        Get-Content Vault.json -Raw | Should -Not -Match 'Secret-Initial-42'
    }

    It 'restitue le secret, consigne le motif, et reste une liste JSON avec un seul secret' {
        Invoke-Script "$Root\Add-VaultSecret.ps1" @{ SecretName = 'svc-a'; SamAccountName = 'svc-a'; Password = $pwd1 } | Out-Null
        (Get-Content Vault.json -Raw).TrimStart([char]0xFEFF).Trim() | Should -Match '^\['
        $r = (Invoke-Script "$Root\Get-VaultSecret.ps1" @{ SecretName = 'svc-a'; Reason = 'Incident INC-1' }).Output
        $r.Status | Should -Be 'Success'
        $r.Secret | Should -BeOfType [Security.SecureString]
        ConvertFrom-SecureText $r.Secret | Should -BeExactly 'Secret-Initial-42!'
        $ledger = @(Import-Csv Vault_Checkout_Ledger.csv)
        $ledger.Count | Should -Be 1
        $ledger[0].Reason | Should -Be 'Incident INC-1'
    }

    It 'ajoute au registre un deuxième retrait (registre d''une seule ligne)' {
        Invoke-Script "$Root\Add-VaultSecret.ps1" @{ SecretName = 'svc-a'; SamAccountName = 'svc-a'; Password = $pwd1 } | Out-Null
        Invoke-Script "$Root\Get-VaultSecret.ps1" @{ SecretName = 'svc-a'; Reason = 'premier' } | Out-Null
        (Invoke-Script "$Root\Get-VaultSecret.ps1" @{ SecretName = 'svc-a'; Reason = 'second' }).Output.Status | Should -Be 'Success'
        @(Import-Csv Vault_Checkout_Ledger.csv).Reason -join ',' | Should -Be 'premier,second'
    }

    It 'remplace un secret existant sans toucher aux autres' {
        Invoke-Script "$Root\Add-VaultSecret.ps1" @{ SecretName = 'svc-a'; SamAccountName = 'svc-a'; Password = $pwd1 } | Out-Null
        Invoke-Script "$Root\Add-VaultSecret.ps1" @{ SecretName = 'svc-b'; SamAccountName = 'svc-b'; Password = $pwd1 } | Out-Null
        Invoke-Script "$Root\Add-VaultSecret.ps1" @{ SecretName = 'svc-a'; SamAccountName = 'svc-a'; Password = (ConvertTo-SecureString 'Nouveau-7!' -AsPlainText -Force) } | Out-Null
        @(Get-Content Vault.json -Raw | ConvertFrom-Json | ForEach-Object { $_ }).Count | Should -Be 2
        ConvertFrom-SecureText (Invoke-Script "$Root\Get-VaultSecret.ps1" @{ SecretName = 'svc-a'; Reason = 'x' }).Output.Secret | Should -BeExactly 'Nouveau-7!'
        ConvertFrom-SecureText (Invoke-Script "$Root\Get-VaultSecret.ps1" @{ SecretName = 'svc-b'; Reason = 'x' }).Output.Secret | Should -BeExactly 'Secret-Initial-42!'
    }

    It 'refuse un secret inconnu, sans rien consigner' {
        Invoke-Script "$Root\Add-VaultSecret.ps1" @{ SecretName = 'svc-a'; SamAccountName = 'svc-a'; Password = $pwd1 } | Out-Null
        $r = (Invoke-Script "$Root\Get-VaultSecret.ps1" @{ SecretName = 'inconnu'; Reason = 'x' }).Output
        $r.Status | Should -Be 'Failed'
        Test-Path Vault_Checkout_Ledger.csv | Should -BeFalse
    }

    It 'ne déchiffre rien avec une autre clé' {
        Invoke-Script "$Root\Add-VaultSecret.ps1" @{ SecretName = 'svc-a'; SamAccountName = 'svc-a'; Password = $pwd1 } | Out-Null
        $other = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($other)
        [IO.File]::WriteAllBytes("$PWD\autre.key", $other)
        $res = (Invoke-Script "$Root\Get-VaultSecret.ps1" @{ SecretName = 'svc-a'; Reason = 'x'; KeyFile = 'autre.key' }).Output
        $res.Status | Should -Be 'Failed'
        $res.Secret | Should -BeNullOrEmpty
        Test-Path Vault_Checkout_Ledger.csv | Should -BeFalse -Because 'un retrait qui n''a rien restitué n''est pas consigné'
    }
}

Describe 'Rotation du secret' {
    BeforeEach {
        $D = Join-Path $TestDrive ([guid]::NewGuid())
        New-Item -ItemType Directory $D | Out-Null
        Push-Location $D
        $global:Ad.FailPassword = $false; $global:Ad.Passwords.Clear(); $global:Ad.Calls.Clear()
        Invoke-Script "$Root\Add-VaultSecret.ps1" @{ SecretName = 'adm-bastion-dc'; SamAccountName = 'adm-bastion-dc'; Password = (ConvertTo-SecureString 'Ancien-1!' -AsPlainText -Force) } | Out-Null
        $cred = New-TestCredential
    }
    AfterEach { Pop-Location }

    It 'pose le nouveau mot de passe dans l''annuaire et le même dans le coffre' {
        (Invoke-Script "$Root\Rotate-VaultSecret.ps1" @{ SecretName = 'adm-bastion-dc'; Credential = $cred }).Output.Status | Should -Be 'Success'
        $inAd = $global:Ad.Passwords['adm-bastion-dc']
        $inAd | Should -Not -BeNullOrEmpty
        $inAd | Should -Not -Be 'Ancien-1!'
        ConvertFrom-SecureText (Invoke-Script "$Root\Get-VaultSecret.ps1" @{ SecretName = 'adm-bastion-dc'; Reason = 'contrôle' }).Output.Secret | Should -BeExactly $inAd
    }

    It 'génère un mot de passe de 20 caractères avec les 4 catégories, différent à chaque rotation' {
        $seen = @{}
        foreach ($i in 1..15) {
            Invoke-Script "$Root\Rotate-VaultSecret.ps1" @{ SecretName = 'adm-bastion-dc'; Credential = $cred } | Out-Null
            $p = $global:Ad.Passwords['adm-bastion-dc']
            $p.Length | Should -Be 20
            $p | Should -MatchExactly '[A-Z]'
            $p | Should -MatchExactly '[a-z]'
            $p | Should -Match '[0-9]'
            $p | Should -Match '[^A-Za-z0-9]'
            $seen[$p] = $true
        }
        $seen.Count | Should -Be 15
    }

    It 'n''utilise pas Get-Random, prévisible, pour le mot de passe' {
        # Lignes de code seulement : un commentaire peut expliquer pourquoi Get-Random est écarté.
        @(Get-Content "$Root\Rotate-VaultSecret.ps1" | Where-Object { $_ -notmatch '^\s*#' -and ($_ -replace '#.*$', '') -match 'Get-Random' }).Count | Should -Be 0
    }

    It 'laisse le coffre intact si l''annuaire refuse le changement' {
        $before = [IO.File]::ReadAllBytes("$PWD\Vault.json")
        $global:Ad.FailPassword = $true
        $r = (Invoke-Script "$Root\Rotate-VaultSecret.ps1" @{ SecretName = 'adm-bastion-dc'; Credential = $cred }).Output
        $r.Status | Should -Be 'Failed'
        [Convert]::ToBase64String([IO.File]::ReadAllBytes("$PWD\Vault.json")) | Should -Be ([Convert]::ToBase64String($before))
        ConvertFrom-SecureText (Invoke-Script "$Root\Get-VaultSecret.ps1" @{ SecretName = 'adm-bastion-dc'; Reason = 'x' }).Output.Secret | Should -BeExactly 'Ancien-1!'
    }
}
