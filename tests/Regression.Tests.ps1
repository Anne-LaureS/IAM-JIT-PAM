# Revue des comptes à privilèges rejouée sur les données d'exemple d'IAM-Access-Recertification
# (dépôt voisin) : Privileged_Account_Review.csv, qui alimente le dashboard d'IAM-Governance-Roadmap,
# doit en être exactement le résultat.

BeforeDiscovery {
    $sample = Join-Path (Split-Path $PSScriptRoot -Parent) '..\IAM-Access-Recertification\sample-data'
    $missing = -not (Test-Path (Join-Path $sample 'LDAP_Applications_Roles_Audit.csv'))
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $Root = $script:RepoRoot
}

Describe 'Revue des comptes à privilèges' -Skip:$missing {
    It 'Get-PrivilegedAccountReview reproduit Privileged_Account_Review.csv' {
        $out = Join-Path $TestDrive 'review.csv'
        Invoke-Script "$Root\Get-PrivilegedAccountReview.ps1" @{ AsOf = [datetime]'2026-11-28'; OutputCsv = $out } | Out-Null
        Get-RowSet $out | Should -BeExactly (Get-RowSet "$Root\Privileged_Account_Review.csv")
    }

    It 'compte 32 comptes, dont 14 conformes, comme le README' {
        $rows = @(Import-Csv "$Root\Privileged_Account_Review.csv")
        $rows.Count | Should -Be 32
        @($rows | Where-Object Compliant -eq 'Oui').Count | Should -Be 14
    }
}
