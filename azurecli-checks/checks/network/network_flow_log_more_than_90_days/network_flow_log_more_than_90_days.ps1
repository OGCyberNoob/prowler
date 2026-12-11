# network_flow_log_more_than_90_days
# For every Network Watcher: FAIL when it has no flow logs, when a flow log is
# disabled, or when an enabled flow log keeps data for 1-89 days (0 means
# "keep forever" and passes, as in Prowler). The first failing flow log
# decides the message. Flow logs are read through ARM.
. (Join-Path $env:AZCC_LIB 'common.ps1')

# Get-ArmRowsSoft PATH ROWS_QUERY: like Arm-Rows, but never throws. Returns
# @{Ok; Rows; Error}; Error is the full az error text. A 404 counts as an
# empty collection (rows of pages already read are kept).
function Get-ArmRowsSoft([string]$Path, [string]$RowsQuery) {
    $url = "$ARM_URL$Path"
    $query = "{azccNext: nextLink, azccRows: $RowsQuery}"
    $rows = @()
    while ($url) {
        $r = Invoke-Az rest --method get --url $url --query $query --only-show-errors -o json
        if ($r.Code -ne 0) {
            if ($r.Err -clike '*NotFound*') { break }
            return [pscustomobject]@{ Ok = $false; Rows = @(); Error = $r.Err }
        }
        $page = ConvertFrom-AzJson $r.Out
        foreach ($row in @($page.azccRows)) { if ($null -ne $row) { $rows += , $row } }
        $url = "$($page.azccNext)"
    }
    [pscustomobject]@{ Ok = $true; Rows = $rows; Error = '' }
}

$watchers = @(Az-Json network watcher list --subscription $SUBSCRIPTION_ID `
        --query '[].{id: id, name: name, location: location}')

$flowQuery = @'
value[].[
  (properties.enabled == `true` && 'true') || 'false',
  to_string(properties.retentionPolicy.days || `0`)
]
'@

foreach ($nw in $watchers) {
    if (-not $nw.id) { continue }
    if (-not (Rg-Selected $nw.id)) { continue }
    $res = Get-ArmRowsSoft "$($nw.id)/flowLogs?api-version=2024-05-01" $flowQuery
    if (-not $res.Ok) {
        $err = $res.Error.Replace("`n", ' ')
        Emit MANUAL $nw.id $nw.name $nw.location "Network Watcher $($nw.name) flow logs could not be listed: $err"
        continue
    }
    $flowLogs = @($res.Rows)
    if ($flowLogs.Count -eq 0) {
        Emit FAIL $nw.id $nw.name $nw.location "Network Watcher $($nw.name) has no flow logs"
        continue
    }
    $status = 'PASS'
    $msg = "Network Watcher $($nw.name) has flow logs enabled for more than 90 days"
    foreach ($fl in $flowLogs) {
        $fl = @($fl)
        if (-not $fl[0]) { continue }
        $d = "$($fl[1])"
        if ($d -notmatch '^[0-9]+\z') { $d = '0' }
        $days = [decimal]$d
        if ($fl[0] -ne 'true') {
            $status = 'FAIL'
            $msg = "Network Watcher $($nw.name) has flow logs disabled"
            break
        } elseif ($days -lt 90 -and $days -ne 0) {
            $status = 'FAIL'
            $msg = "Network Watcher $($nw.name) flow logs retention policy is less than 90 days"
            break
        }
    }
    Emit $status $nw.id $nw.name $nw.location $msg
}
