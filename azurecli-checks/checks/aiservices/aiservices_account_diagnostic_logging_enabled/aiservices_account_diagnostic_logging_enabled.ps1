# aiservices_account_diagnostic_logging_enabled
# PASS when at least one Azure Monitor diagnostic setting of the account has
# the `Audit` category, or the `audit` / `allLogs` category group, enabled.
# MANUAL when the diagnostic settings cannot be read (as in Prowler).
# One ARM call per account (diagnostic settings are a per-resource extension).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$accounts = @(Az-Json cognitiveservices account list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location, kind: kind}")

foreach ($a in $accounts) {
    if (-not (Rg-Selected $a.id)) { continue }
    $prefix = "AI services account $($a.name) (kind $($a.kind))"
    $r = Az-Try rest --method get `
        --url "$ARM_URL$($a.id)/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview" `
        --query 'value[].logs[]'
    if (-not $r.Ok) {
        Emit MANUAL $a.id $a.name $a.location "$prefix diagnostic settings could not be read; grant Microsoft.Insights/diagnosticSettings/read (included in Reader) to evaluate audit logging."
        continue
    }
    # -eq / -in compare strings case-insensitively in PowerShell.
    $audit = @($r.Data | Where-Object {
            $_.enabled -eq $true -and ($_.category -eq 'audit' -or $_.categoryGroup -in 'audit', 'allLogs')
        })
    if ($audit.Count -gt 0) {
        Emit PASS $a.id $a.name $a.location "$prefix has a diagnostic setting that sends audit logs."
    } else {
        Emit FAIL $a.id $a.name $a.location "$prefix has no diagnostic setting that sends audit logs."
    }
}
