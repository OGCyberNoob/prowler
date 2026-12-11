# network_watcher_enabled
# As in Prowler, every location returned by the subscription's
# list-locations API must have a Network Watcher. FAIL (one finding for the
# subscription) listing the missing locations; otherwise PASS per watcher.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$locations = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/locations?api-version=2022-12-01" 'value[].name')
$watchers = @(Az-Json network watcher list --subscription $SUBSCRIPTION_ID `
        --query '[].{id: id, name: name, location: location}')

# Location names are compared case-sensitively, as in the bash check.
$have = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
foreach ($w in $watchers) {
    if (-not $w.id) { continue }
    [void]$have.Add("$($w.location)")
}

$missing = @()
foreach ($loc in @($locations | ForEach-Object { "$_" } | Where-Object { $_ } | Sort-Object -Unique -CaseSensitive)) {
    if (-not $have.Contains($loc)) { $missing += $loc }
}

if ($missing.Count -gt 0) {
    Emit FAIL "/subscriptions/$SUBSCRIPTION_ID" $SUBSCRIPTION_ID 'global' `
        "Network Watcher is not enabled for the following locations in the subscription: $($missing -join ', ')."
} else {
    foreach ($w in $watchers) {
        if (-not $w.id) { continue }
        Emit PASS $w.id $w.name $w.location `
            "Network Watcher $($w.name) is enabled in location $($w.location) in the subscription."
    }
}
