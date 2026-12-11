# defender_ensure_notify_alerts_severity_is_high
# PASS for each security contact configuration whose 'Alert' notification
# source has a minimalSeverity set and lower than Critical (High/Medium/Low).
# Uses the same securityContacts REST api-version as Prowler (2023-12-01-preview).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
value[].{
  id: id || '', name: name || 'Security Contact',
  sev: ((properties.notificationsSources || `[]`)[?sourceType=='Alert' && minimalSeverity != null].minimalSeverity | [-1])
}
'@
$contacts = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Security/securityContacts?api-version=2023-12-01-preview" $q)

foreach ($c in $contacts) {
    if ("$($c.id)$($c.name)" -eq '') { continue }
    $sev = "$($c.sev)"
    if ($sev -ne '' -and $sev -cne 'Critical') {
        Emit PASS $c.id $c.name 'global' "Notifications are enabled for alerts with a minimum severity of high or lower ($sev)."
    } else {
        Emit FAIL $c.id $c.name 'global' 'Notifications are not enabled for alerts with a minimum severity of high or lower.'
    }
}
