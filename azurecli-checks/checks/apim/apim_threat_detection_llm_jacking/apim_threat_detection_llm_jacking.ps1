# apim_threat_detection_llm_jacking
# For every APIM instance whose diagnostic settings send GatewayLogs (or the
# allLogs group) to a Log Analytics workspace, query ApiManagementGatewayLogs
# for the last N minutes (cfg apim_threat_detection_llm_jacking_minutes).
# A caller IP is reported (FAIL) when the share of distinct monitored LLM
# operations it called (cfg apim_threat_detection_llm_jacking_actions) is above
# cfg apim_threat_detection_llm_jacking_threshold. Otherwise one PASS for the
# subscription.
#
# The workspace is queried through the ARM proxy of the Log Analytics query API
# (GET <workspace id>/api/query), a read-only query that needs only ARM
# credentials and works with $ARM_URL in every cloud. Instances whose
# workspace cannot be queried contribute no logs, as in Prowler.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$THRESHOLD = Cfg 'apim_threat_detection_llm_jacking_threshold' '0.1'
$MINUTES = Cfg 'apim_threat_detection_llm_jacking_minutes' '1440'
$ACTIONS = Cfg 'apim_threat_detection_llm_jacking_actions' 'ImageGenerations_Create,ChatCompletions_Create,Completions_Create,Embeddings_Create,FineTuning_Jobs_Create,Models_List,Deployments_List,Deployments_Get,Deployments_Create,Deployments_Delete,Messages_Create,Claude_Create,GenerateContent,GenerateText,GenerateImage,Llama_Create,CodeLlama_Create,Gemini_Generate,Claude_Generate,Llama_Generate'
# split like bash `IFS=',' read -a`: a single trailing comma adds no item
$actionsText = $ACTIONS
if ($actionsText.EndsWith(',')) { $actionsText = $actionsText.Substring(0, $actionsText.Length - 1) }
$actionList = if ($actionsText) { @($actionsText -split ',') } else { @() }
$totalActions = $actionList.Count

$instances = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.ApiManagement/service?api-version=2022-08-01" `
    'value[].{id: id, name: name}')

$workspaceQuery = @'
value[?properties.workspaceId && properties.logs[?enabled == `true` && (category == 'GatewayLogs' || categoryGroup == 'allLogs')]] | [0].properties.workspaceId
'@
$kqlTemplate = @'
ApiManagementGatewayLogs
| where _ResourceId has '{{ID}}'
| where isnotempty(OperationId) and isnotempty(CallerIpAddress)
| distinct CallerIpAddress, OperationId
'@

# distinct "ip<TAB>operation" pairs for monitored operations
$pairs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
foreach ($inst in $instances) {
    if (-not $inst.id) { continue }
    if (-not (Rg-Selected $inst.id)) { continue }
    $diagUrl = "$ARM_URL$($inst.id)/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview"
    try {
        $workspace = "$(Rest-Json $diagUrl $workspaceQuery)"
    } catch {
        $workspace = ''
    }
    if (-not $workspace) { continue }

    $kql = $kqlTemplate.Replace('{{ID}}', $inst.id)
    $url = "$ARM_URL$workspace/api/query?api-version=2020-08-01&timespan=PT${MINUTES}M&query=$([uri]::EscapeDataString($kql))"
    try {
        $rows = @(Rest-Json $url '(Tables || tables)[0] | Rows || rows')
    } catch {
        [Console]::Error.WriteLine("azcc: ${CHECK_ID}: could not query workspace $workspace for $($inst.name)")
        continue
    }
    foreach ($row in $rows) {
        $cells = @($row)
        $ip = "$($cells[0])"
        $op = if ($cells.Count -gt 1) { "$($cells[1])" } else { '' }
        if (-not $ip -or -not $op) { continue }
        if ($actionList -ccontains $op) { [void]$pairs.Add("$ip`t$op") }
    }
}

$found = $false
if ($pairs.Count -gt 0 -and $totalActions -gt 0) {
    # like awk's "thr + 0": a non-numeric threshold counts as 0
    $inv = [cultureinfo]::InvariantCulture
    $thr = 0.0
    [void][double]::TryParse($THRESHOLD, [System.Globalization.NumberStyles]::Float, $inv, [ref]$thr)
    # IPs compared case-sensitively, as awk does
    $perIp = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
    foreach ($p in $pairs) {
        $ip = $p.Split("`t")[0]
        if ($perIp.ContainsKey($ip)) { $perIp[$ip] = $perIp[$ip] + 1 } else { $perIp[$ip] = 1 }
    }
    foreach ($ip in @($perIp.Keys)) {
        # ratio rounded to 2 decimals, printed like Python's float str
        $r = ([double]$perIp[$ip] / $totalActions).ToString('F2', $inv)
        if ([double]::Parse($r, $inv) -gt $thr) {
            $ratio = ($r -replace '0+$', '') -replace '\.$', '.0'
            $found = $true
            Emit FAIL $ip $ip 'global' "Potential LLM Jacking attack detected from IP address $ip with an action ratio of $ratio, above the configured threshold of $THRESHOLD."
        }
    }
}

if (-not $found) {
    $subName = if ($SUBSCRIPTION_NAME) { $SUBSCRIPTION_NAME } else { $SUBSCRIPTION_ID }
    Emit PASS "/subscriptions/$SUBSCRIPTION_ID" $subName 'global' `
        "No potential LLM Jacking attacks detected across monitored APIM instances in the last $MINUTES minutes."
}
