# Analyse statique de tous les scripts du dépôt (PSScriptAnalyzer, réglages de
# PSScriptAnalyzerSettings.psd1) : aucune erreur ni aucun avertissement accepté.

BeforeDiscovery {
    $root = Split-Path $PSScriptRoot -Parent
    $scripts = @(Get-ChildItem $root -Recurse -Filter *.ps1 |
        Where-Object { $_.FullName -notmatch '[\\/]tests[\\/]' } |
        ForEach-Object { @{ Name = $_.FullName.Substring($root.Length + 1); Path = $_.FullName } })
}

BeforeAll {
    $settings = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSScriptAnalyzerSettings.psd1'
}

Describe 'Analyse statique' {
    It '<Name> : aucun avertissement ni erreur' -ForEach $scripts {
        $findings = @(Invoke-ScriptAnalyzer -Path $Path -Settings $settings -Severity Warning, Error)
        ($findings | ForEach-Object { "ligne $($_.Line) : $($_.RuleName) — $($_.Message)" }) -join "`n" | Should -BeNullOrEmpty
    }

    It '<Name> : encodé en UTF-8 avec BOM (lu correctement par Windows PowerShell 5.1)' -ForEach $scripts {
        $bytes = [IO.File]::ReadAllBytes($Path)
        $hasNonAscii = @($bytes | Where-Object { $_ -gt 127 }).Count -gt 0
        if ($hasNonAscii) { $bytes[0..2] -join ',' | Should -Be '239,187,191' }
    }
}
