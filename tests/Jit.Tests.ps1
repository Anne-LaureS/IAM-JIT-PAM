# Accès juste-à-temps : politique d'attribution, registre, révocation à l'expiration (annuaire simulé).

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $Root = $script:RepoRoot
    Install-AdDouble
    $cred = New-TestCredential 'SOCIETY\operateur'
    function Grant([hashtable]$p) {
        $base = @{ SamAccountName = 'adm-mfabre'; GroupName = 'PAM-Privileged-Test'; DurationMinutes = 15
                   Reason = 'Maintenance'; ApprovedBy = 'kdupuis'; Credential = $cred }
        foreach ($k in $p.Keys) { $base[$k] = $p[$k] }
        # Compte qui écrit dans l'annuaire, donné par son nom dans les données des cas de test.
        if ($base.ContainsKey('CredentialUser')) { $base.Credential = New-TestCredential $base.CredentialUser; $base.Remove('CredentialUser') }
        (Invoke-Script "$Root\Grant-JitAccess.ps1" $base).Output
    }
}

AfterAll { Remove-AdDouble }

Describe 'Politique d''attribution (jit-policy.json)' {
    BeforeEach {
        $D = Join-Path $TestDrive ([guid]::NewGuid()); New-Item -ItemType Directory $D | Out-Null; Push-Location $D
        $global:Ad.Calls.Clear(); $global:Ad.Members.Clear(); $global:Ad.FailRemove = $false
    }
    AfterEach { Pop-Location }

    It 'refuse <Case>, sans rien écrire dans l''annuaire' -ForEach @(
        @{ Case = 'une durée au-delà du maximum du groupe (30 min)'; P = @{ DurationMinutes = 31 }; Message = 'maximum 30' }
        @{ Case = 'une durée au-delà du maximum par défaut (60 min)'; P = @{ GroupName = 'Autre-Groupe'; DurationMinutes = 61 }; Message = 'maximum 60' }
        @{ Case = 'un compte nominatif'; P = @{ SamAccountName = 'mfabre' }; Message = 'compte nominatif' }
        @{ Case = 'une demande sans approbateur'; P = @{ ApprovedBy = '' }; Message = 'approbateur requis' }
        @{ Case = 'l''auto-approbation (compte nominatif du bénéficiaire)'; P = @{ ApprovedBy = 'mfabre' }; Message = 'propre demande' }
        @{ Case = 'l''auto-approbation (même compte, avec domaine)'; P = @{ ApprovedBy = 'SOCIETY\adm-mfabre' }; Message = 'propre demande' }
        @{ Case = 'l''approbateur qui accorde lui-même l''accès'; P = @{ ApprovedBy = 'operateur' }; Message = '4 yeux' }
        @{ Case = 'l''approbateur qui lance le script (JIT exécuté par son compte de service)'; P = @{ ApprovedBy = $env:USERNAME; CredentialUser = 'SOCIETY\svc-jit-pam' }; Message = '4 yeux' }
    ) {
        $r = Grant $P
        $r.Status | Should -Be 'Refused'
        $r.Error | Should -Match $Message
        $global:Ad.Calls.Count | Should -Be 0
        Test-Path JIT_Access_Ledger.csv | Should -BeFalse
    }

    It 'accorde un groupe sans politique dédiée jusqu''au maximum par défaut' {
        (Grant @{ GroupName = 'Autre-Groupe'; DurationMinutes = 60 }).Status | Should -Be 'Success'
    }
}

Describe 'Attribution et registre' {
    BeforeEach {
        $D = Join-Path $TestDrive ([guid]::NewGuid()); New-Item -ItemType Directory $D | Out-Null; Push-Location $D
        $global:Ad.Calls.Clear(); $global:Ad.Members.Clear(); $global:Ad.FailRemove = $false
    }
    AfterEach { Pop-Location }

    It 'ajoute le compte au groupe et consigne l''échéance, l''approbateur et l''opérateur' {
        $r = Grant @{ DurationMinutes = 20 }
        $r.Status | Should -Be 'Success'
        $global:Ad.Members['PAM-Privileged-Test'] | Should -Contain 'adm-mfabre'
        $l = @(Import-Csv JIT_Access_Ledger.csv)
        $l.Count | Should -Be 1
        ([datetime]$l[0].ExpiresAt - [datetime]$l[0].GrantedAt).TotalMinutes | Should -Be 20
        $l[0].Status | Should -Be 'Active'
        $l[0].ApprovedBy | Should -Be 'kdupuis'
        $l[0].GrantedBy | Should -Be 'SOCIETY\operateur'
        $l[0].Operator | Should -Be "$env:USERDOMAIN\$env:USERNAME"
    }

    It 'avec le compte de service du JIT, garde la personne qui a lancé l''attribution' {
        (Grant @{ Credential = (New-TestCredential 'SOCIETY\svc-jit-pam') }).Status | Should -Be 'Success'
        $l = @(Import-Csv JIT_Access_Ledger.csv)
        $l[0].GrantedBy | Should -Be 'SOCIETY\svc-jit-pam'
        $l[0].Operator | Should -Be "$env:USERDOMAIN\$env:USERNAME"
    }

    It 'conserve un registre d''une seule ligne à l''ancien format (sans ApprovedBy)' {
        '"Person","Group","GrantedAt","ExpiresAt","Reason","GrantedBy","Status"',
        '"adm-old","PAM-Privileged-Test","2026-09-01 10:00:00","2026-09-01 10:10:00","Ancien","SOCIETY\x","Expired"' |
            Set-Content JIT_Access_Ledger.csv -Encoding UTF8
        (Grant @{}).Status | Should -Be 'Success'
        $l = @(Import-Csv JIT_Access_Ledger.csv)
        $l.Count | Should -Be 2
        $l[0].Person | Should -Be 'adm-old'
        $l[1].ApprovedBy | Should -Be 'kdupuis'
    }

    It 'annule l''attribution si le registre ne peut pas être écrit' {
        $r = Grant @{ LedgerCsv = (Join-Path $D 'dossier-absent\registre.csv') }
        $r.Status | Should -Be 'Failed'
        $r.Error | Should -Match 'attribution annulée'
        ($global:Ad.Calls | ForEach-Object Command) -join ',' | Should -Be 'Add,Remove'
        $global:Ad.Members['PAM-Privileged-Test'] | Should -Not -Contain 'adm-mfabre'
    }
}

Describe 'Révocation à l''expiration' {
    BeforeEach {
        $D = Join-Path $TestDrive ([guid]::NewGuid()); New-Item -ItemType Directory $D | Out-Null; Push-Location $D
        $global:Ad.Calls.Clear(); $global:Ad.Members.Clear(); $global:Ad.FailRemove = $false; $global:Ad.FailLookup = $null
        $fmt = 'yyyy-MM-dd HH:mm:ss'; $now = Get-Date
        @(
            [PSCustomObject]@{ Person = 'adm-a'; Group = 'G1'; GrantedAt = $now.AddMinutes(-40).ToString($fmt); ExpiresAt = $now.AddMinutes(-10).ToString($fmt); Reason = 'r'; GrantedBy = 'x'; ApprovedBy = 'y'; Status = 'Active' }
            [PSCustomObject]@{ Person = 'adm-b'; Group = 'G1'; GrantedAt = $now.AddMinutes(-5).ToString($fmt); ExpiresAt = $now.AddMinutes(25).ToString($fmt); Reason = 'r'; GrantedBy = 'x'; ApprovedBy = 'y'; Status = 'Active' }
            [PSCustomObject]@{ Person = 'adm-c'; Group = 'G1'; GrantedAt = $now.AddDays(-2).ToString($fmt); ExpiresAt = $now.AddDays(-2).AddMinutes(10).ToString($fmt); Reason = 'r'; GrantedBy = 'x'; ApprovedBy = 'y'; Status = 'Expired' }
        ) | Export-Csv JIT_Access_Ledger.csv -NoTypeInformation -Encoding UTF8
        $global:Ad.Members['G1'] = [System.Collections.Generic.List[string]]@('adm-a', 'adm-b')
        function Get-Status($person) { (Import-Csv JIT_Access_Ledger.csv | Where-Object Person -eq $person).Status }
    }
    AfterEach { Pop-Location }

    It 'retire seulement les accès échus, et laisse les autres lignes' {
        (Invoke-Script "$Root\Revoke-ExpiredJitAccess.ps1" @{ Credential = $cred }).ExitCode | Should -Be 0
        $global:Ad.Members['G1'] -join ',' | Should -Be 'adm-b'
        Get-Status 'adm-a' | Should -Be 'Expired'
        Get-Status 'adm-b' | Should -Be 'Active'
        Get-Status 'adm-c' | Should -Be 'Expired'
        @($global:Ad.Calls | Where-Object Command -eq 'Remove').Count | Should -Be 1
    }

    It 'marque « ExpiredManually » un accès déjà retiré à la main' {
        $global:Ad.FailRemove = $true
        [void]$global:Ad.Members['G1'].Remove('adm-a')
        (Invoke-Script "$Root\Revoke-ExpiredJitAccess.ps1" @{ Credential = $cred }).ExitCode | Should -Be 0
        Get-Status 'adm-a' | Should -Be 'ExpiredManually'
    }

    It 'marque « ExpiredManually » un accès dont le groupe ou le compte a été supprimé' {
        $global:Ad.FailRemove = $true; $global:Ad.FailLookup = 'NotFound'
        (Invoke-Script "$Root\Revoke-ExpiredJitAccess.ps1" @{ Credential = $cred }).ExitCode | Should -Be 0
        Get-Status 'adm-a' | Should -Be 'ExpiredManually'
    }

    It 'garde « Active », pour la retenter, une révocation en échec alors que le compte est encore membre' {
        $global:Ad.FailRemove = $true
        (Invoke-Script "$Root\Revoke-ExpiredJitAccess.ps1" @{ Credential = $cred }).ExitCode | Should -Be 1
        Get-Status 'adm-a' | Should -Be 'Active'
        # Passage suivant, annuaire rétabli : l'accès est bien retiré.
        $global:Ad.FailRemove = $false
        (Invoke-Script "$Root\Revoke-ExpiredJitAccess.ps1" @{ Credential = $cred }).ExitCode | Should -Be 0
        Get-Status 'adm-a' | Should -Be 'Expired'
        $global:Ad.Members['G1'] | Should -Not -Contain 'adm-a'
    }

    It 'garde « Active » si l''annuaire ne permet pas de vérifier l''appartenance' {
        $global:Ad.FailRemove = $true; $global:Ad.FailLookup = 'Unavailable'
        (Invoke-Script "$Root\Revoke-ExpiredJitAccess.ps1" @{ Credential = $cred }).ExitCode | Should -Be 1
        Get-Status 'adm-a' | Should -Be 'Active'
    }
}
