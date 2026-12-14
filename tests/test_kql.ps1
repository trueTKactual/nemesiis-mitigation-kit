#!/usr/bin/env pwsh
# Parse every query in detections/kql/nemesiis_hunting.kql with Microsoft's Kusto.Language library and report syntax diagnostics.
# Usage: pwsh tests/test_kql.ps1 -KustoDll <path to Kusto.Language.dll from the Microsoft.Azure.Kusto.Language NuGet package (lib/net6.0)>
param([Parameter(Mandatory)][string]$KustoDll)
$ErrorActionPreference = 'Stop'
Add-Type -Path $KustoDll
$file = Join-Path $PSScriptRoot '..' 'detections' 'kql' 'nemesiis_hunting.kql'
$text = Get-Content -Raw -Path $file
$blocks = [regex]::Split($text, '(?m)^// ---- ') | Where-Object { $_ -match '^Q\d+' }
$fail = 0
foreach ($b in $blocks) {
    $lines = $b -split '\r?\n'
    $name = $lines[0].Trim()
    $query = ($lines | Select-Object -Skip 1) -join [Environment]::NewLine
    $code = [Kusto.Language.KustoCode]::Parse($query)
    $diags = $code.GetSyntaxDiagnostics()
    if ($diags.Count -eq 0) { Write-Output "PASS  $name" }
    else { $fail++; Write-Output "FAIL  $name"; foreach ($d in $diags) { Write-Output ("      {0} at {1}: {2}" -f $d.Severity, $d.Start, $d.Message) } }
}
Write-Output ("RESULT: {0} queries, {1} with syntax errors" -f $blocks.Count, $fail)
exit $fail
