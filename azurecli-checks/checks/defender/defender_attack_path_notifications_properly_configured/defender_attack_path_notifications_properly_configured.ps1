# defender_attack_path_notifications_properly_configured
# PASS for each security contact configuration whose 'AttackPath' notification
# source has a minimalRiskLevel at or below the configured threshold
# (config: defender_attack_path_minimal_risk_level, default High; order
# Low < Medium < High < Critical). FAIL when unset or above the threshold.
# Uses the same securityContacts REST api-version as Prowler (2023-12-01-preview).
. (Join-Path $env:AZCC_LIB 'common.ps1')

function Get-RiskIndex([string]$Level) {
    switch -CaseSensitive ($Level) {
        'Low' { return 0 }
        'Medium' { return 1 }
        'High' { return 2 }
        'Critical' { return 3 }
    }
    -1
}

$minLevel = Cfg 'defender_attack_path_minimal_risk_level' 'High'
$minIdx = Get-RiskIndex $minLevel
if ($minIdx -lt 0) { $minIdx = 2 }

$q = @'
value[].{
  id: id || '', name: name || 'Security Contact',
  level: ((properties.notificationsSources || `[]`)[?sourceType=='AttackPath' && minimalRiskLevel != null].minimalRiskLevel | [-1])
}
'@
$contacts = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Security/securityContacts?api-version=2023-12-01-preview" $q)

foreach ($c in $contacts) {
    if ("$($c.id)$($c.name)" -eq '') { continue }
    $level = "$($c.level)"
    $idx = Get-RiskIndex $level
    if ($idx -lt 0) {
        Emit FAIL $c.id $c.name 'global' "Attack path notifications are not enabled for security contact $($c.name)."
    } elseif ($idx -le $minIdx) {
        Emit PASS $c.id $c.name 'global' "Attack path notifications are enabled with minimal risk level $level for security contact $($c.name)."
    } else {
        Emit FAIL $c.id $c.name 'global' "Attack path notifications are enabled with minimal risk level $level for security contact $($c.name)."
    }
}
