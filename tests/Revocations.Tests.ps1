# Passage planifié des révocations (Invoke-PamRevocations.ps1) et définition de la tâche planifiée.
# Les deux scripts de révocation sont remplacés par des doublures qui notent le compte avec lequel
# ils sont appelés et terminent avec le code demandé ; le coffre, lui, est réel.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $Root = $script:RepoRoot

    function New-RevocationSandbox {
        $dir = Join-Path $TestDrive ([guid]::NewGuid())
        New-Item -ItemType Directory "$dir\bastion-lab" -Force | Out-Null
        foreach ($f in 'Invoke-PamRevocations.ps1', 'Get-VaultSecret.ps1', 'Add-VaultSecret.ps1') { Copy-Item "$Root\$f" $dir }
        $fake = @'
param($Server, $Credential, $LedgerCsv)
Add-Content -Path (Join-Path $PSScriptRoot '..\calls.txt'.Replace('..\', $(if ($PSScriptRoot -like '*bastion-lab') { '..\' } else { '' }))) -Value "NAME|$($Credential.UserName)|$(Split-Path $LedgerCsv -Leaf)"
if ($env:FAKE_EXIT_NAME) { exit [int]$env:FAKE_EXIT_NAME }
'@
        Set-Content "$dir\Revoke-ExpiredJitAccess.ps1" -Value $fake.Replace('NAME', 'jit').Replace('FAKE_EXIT_NAME', 'FAKE_EXIT_JIT') -Encoding UTF8
        Set-Content "$dir\bastion-lab\Revoke-ExpiredBastionSessions.ps1" -Value $fake.Replace('NAME', 'bastion').Replace('FAKE_EXIT_NAME', 'FAKE_EXIT_BASTION') -Encoding UTF8
        Push-Location $dir
        foreach ($name in 'svc-jit-pam', 'adm-bastion-dc') {
            Invoke-Script "$dir\Add-VaultSecret.ps1" @{ SecretName = $name; SamAccountName = $name; Password = (ConvertTo-SecureString "secret-$name" -AsPlainText -Force) } | Out-Null
        }
        Pop-Location
        $dir
    }

    $fmt = 'yyyy-MM-dd HH:mm:ss'
    function Write-JitLedger($dir, [object[]]$rows) {
        $rows | ForEach-Object { [PSCustomObject]@{ Person = $_[0]; Group = 'PAM-Privileged-Test'; GrantedAt = $_[1].AddMinutes(-30).ToString($fmt)
            ExpiresAt = $_[1].ToString($fmt); Reason = 'r'; GrantedBy = 'SOCIETY\svc-jit-pam'; ApprovedBy = 'kdupuis'; Status = $_[2]; Operator = 'x' } } |
            Export-Csv "$dir\JIT_Access_Ledger.csv" -NoTypeInformation -Encoding UTF8
    }
    function Write-BastionLedger($dir, [object[]]$rows) {
        $rows | ForEach-Object { [PSCustomObject]@{ Ticket = $_[0]; User = 'admin-iam'; Target = 'DC1'; Account = 'adm-bastion-dc'
            GrantedAt = $_[1].AddMinutes(-30).ToString($fmt); ExpiresAt = $_[1].ToString($fmt); Reason = 'r'; ApprovedBy = 'kdupuis'
            GrantedBy = 'x'; ConnectionId = '42'; Status = $_[2]; RevokedAt = ''; PasswordRotated = '' } } |
            Export-Csv "$dir\bastion-lab\Bastion_Session_Ledger.csv" -NoTypeInformation -Encoding UTF8
    }
    function Get-Calls($dir) { if (Test-Path "$dir\calls.txt") { @(Get-Content "$dir\calls.txt") } else { @() } }
    function Get-Checkouts($dir) { if (Test-Path "$dir\Vault_Checkout_Ledger.csv") { @(Import-Csv "$dir\Vault_Checkout_Ledger.csv") } else { @() } }
}

Describe 'Passage planifié (Invoke-PamRevocations)' {
    BeforeEach {
        $env:FAKE_EXIT_JIT = ''; $env:FAKE_EXIT_BASTION = ''
        $sb = New-RevocationSandbox
        $now = Get-Date
    }
    AfterEach { $env:FAKE_EXIT_JIT = ''; $env:FAKE_EXIT_BASTION = '' }

    It 'sans rien à révoquer : aucun retrait du coffre, aucun appel, aucun journal' {
        Write-JitLedger $sb @(, @('adm-a', $now.AddMinutes(20), 'Active'))
        Write-BastionLedger $sb @(, @('BAST-1', $now.AddMinutes(-90), 'Expired'))
        (Invoke-Script "$sb\Invoke-PamRevocations.ps1").ExitCode | Should -Be 0
        Get-Calls $sb | Should -BeNullOrEmpty
        Get-Checkouts $sb | Should -BeNullOrEmpty -Because 'un passage sans travail ne doit rien consigner dans le coffre'
        Test-Path "$sb\logs\pam-revocations.log" | Should -BeFalse
    }

    It 'sans registre : rien à faire' {
        (Invoke-Script "$sb\Invoke-PamRevocations.ps1").ExitCode | Should -Be 0
        Get-Calls $sb | Should -BeNullOrEmpty
    }

    It 'accès JIT échu : retire le compte de service du JIT, une fois, et révoque avec lui' {
        Write-JitLedger $sb @(@('adm-a', $now.AddMinutes(-2), 'Active'), @('adm-b', $now.AddMinutes(-1), 'Active'), @('adm-c', $now.AddMinutes(20), 'Active'))
        (Invoke-Script "$sb\Invoke-PamRevocations.ps1").ExitCode | Should -Be 0
        Get-Calls $sb | Should -Be @('jit|SOCIETY\svc-jit-pam|JIT_Access_Ledger.csv')
        $c = @(Get-Checkouts $sb)
        $c.Count | Should -Be 1
        $c[0].SecretName | Should -Be 'svc-jit-pam'
        $c[0].Reason | Should -Be 'Révocation planifiée : 2 accès JIT échu(s)'
        Get-Content "$sb\logs\pam-revocations.log" -Raw | Should -Match 'JIT : 2 accès échu\(s\) traité\(s\) \(adm-a -> PAM-Privileged-Test, adm-b -> PAM-Privileged-Test\)'
    }

    It 'session de bastion échue ou en attente de rotation : révoque avec le compte du bastion lui-même' -ForEach @(
        @{ Case = 'échue'; Status = 'Active'; Minutes = -5 }
        @{ Case = 'rotation en attente'; Status = 'RotationPending'; Minutes = -90 }
    ) {
        Write-BastionLedger $sb @(, @('BAST-1', $now.AddMinutes($Minutes), $Status))
        (Invoke-Script "$sb\Invoke-PamRevocations.ps1").ExitCode | Should -Be 0
        Get-Calls $sb | Should -Be @('bastion|SOCIETY\adm-bastion-dc|Bastion_Session_Ledger.csv')
        @(Get-Checkouts $sb)[0].SecretName | Should -Be 'adm-bastion-dc'
    }

    It 'signale l''échec d''une révocation par le code de sortie et le journal, sans bloquer l''autre' {
        Write-JitLedger $sb @(, @('adm-a', $now.AddMinutes(-2), 'Active'))
        Write-BastionLedger $sb @(, @('BAST-1', $now.AddMinutes(-5), 'Active'))
        $env:FAKE_EXIT_JIT = '1'
        (Invoke-Script "$sb\Invoke-PamRevocations.ps1").ExitCode | Should -Be 1
        (Get-Calls $sb).Count | Should -Be 2 -Because 'la fermeture des sessions du bastion est tentée même si le JIT a échoué'
        Get-Content "$sb\logs\pam-revocations.log" -Raw | Should -Match 'JIT : ÉCHEC - Revoke-ExpiredJitAccess.ps1 a terminé avec le code 1'
    }

    It 'échoue proprement si le secret manque au coffre, sans lancer la révocation' {
        Write-JitLedger $sb @(, @('adm-a', $now.AddMinutes(-2), 'Active'))
        $v = @(Get-Content "$sb\Vault.json" -Raw | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object SecretName -ne 'svc-jit-pam')
        ConvertTo-Json -InputObject $v | Set-Content "$sb\Vault.json" -Encoding UTF8
        (Invoke-Script "$sb\Invoke-PamRevocations.ps1").ExitCode | Should -Be 1
        Get-Calls $sb | Should -BeNullOrEmpty
        Get-Content "$sb\logs\pam-revocations.log" -Raw | Should -Match 'secret svc-jit-pam indisponible'
    }
}

Describe 'Tâche planifiée (Register-PamRevocationTask)' {
    BeforeAll { $task = & "$Root\Register-PamRevocationTask.ps1" -DefinitionOnly }

    It 'se répète toutes les 5 minutes' { $task.Triggers[0].Repetition.Interval | Should -Be 'PT5M' }
    It 'lance Invoke-PamRevocations.ps1 avec Windows PowerShell, sans interaction' {
        $task.Actions[0].Execute | Should -BeLike '*\WindowsPowerShell\v1.0\powershell.exe'
        $task.Actions[0].Arguments | Should -Match '-NonInteractive'
        $task.Actions[0].Arguments | Should -Match ([regex]::Escape((Join-Path $Root 'Invoke-PamRevocations.ps1')))
    }
    It 'tourne session fermée sans mot de passe stocké (S4U), sans privilège élevé' {
        $task.Principal.LogonType | Should -Be 'S4U'
        $task.Principal.RunLevel | Should -Be 'Limited'
    }
    It 'une seule instance à la fois, arrêtée au bout de 4 minutes' {
        $task.Settings.MultipleInstances | Should -Be 'IgnoreNew'
        $task.Settings.ExecutionTimeLimit | Should -Be 'PT4M'
    }
}
