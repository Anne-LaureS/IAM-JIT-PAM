# Revue des comptes à privilèges rejouée sur le dernier relevé d'IAM-Access-Recertification (dépôt voisin) :
# Privileged_Account_Review.csv, qui alimente le dashboard d'IAM-Governance-Roadmap, doit en être exactement
# le résultat. Le mode -SampleOnly (audit d'origine) reste vérifié.

BeforeDiscovery {
    $recert = Join-Path (Split-Path $PSScriptRoot -Parent) '..\IAM-Access-Recertification'
    $missing = -not ((Test-Path (Join-Path $recert 'sample-data\LDAP_Applications_Roles_Audit.csv')) -and (Test-Path (Join-Path $recert 'releves')))
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $Root = $script:RepoRoot
}

Describe 'Revue des comptes à privilèges' -Skip:$missing {
    It 'Get-PrivilegedAccountReview reproduit Privileged_Account_Review.csv (dernier relevé)' {
        $out = Join-Path $TestDrive 'review.csv'
        Invoke-Script "$Root\Get-PrivilegedAccountReview.ps1" @{ OutputCsv = $out } | Out-Null
        Get-RowSet $out | Should -BeExactly (Get-RowSet "$Root\Privileged_Account_Review.csv")
    }

    It 'compte 28 comptes, dont 16 conformes et 12 comptes nominatifs, comme le README' {
        $rows = @(Import-Csv "$Root\Privileged_Account_Review.csv")
        $rows.Count | Should -Be 28
        @($rows | Where-Object Compliant -eq 'Oui').Count | Should -Be 16
        @($rows | Where-Object { $_.Findings -like 'Compte nominatif*' }).Count | Should -Be 12
    }

    It 'avec -SampleOnly, retrouve l''audit d''origine : 32 comptes, 14 conformes, 15 nominatifs' {
        $out = Join-Path $TestDrive 'sample.csv'
        Invoke-Script "$Root\Get-PrivilegedAccountReview.ps1" @{ SampleOnly = $true; AsOf = [datetime]'2026-11-28'; OutputCsv = $out } | Out-Null
        $rows = @(Import-Csv $out)
        $rows.Count | Should -Be 32
        @($rows | Where-Object Compliant -eq 'Oui').Count | Should -Be 14
        @($rows | Where-Object { $_.Findings -like 'Compte nominatif*' }).Count | Should -Be 15
    }
}
