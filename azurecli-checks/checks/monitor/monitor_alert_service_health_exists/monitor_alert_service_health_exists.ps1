# monitor_alert_service_health_exists
# PASS when an enabled activity log alert rule has, in its allOf condition,
# category == ServiceHealth and properties.incidentType == Incident.
# The first matching rule is reported; otherwise one FAIL for the subscription.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
value[?enabled == `true`
         && length((condition.allOf || `[]`)[?field == 'category' && equals == 'ServiceHealth']) > `0`
         && length((condition.allOf || `[]`)[?field == 'properties.incidentType' && equals == 'Incident']) > `0`
        ].{id: id, name: name}
'@
$rules = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Insights/activityLogAlerts?api-version=2020-10-01" $q)

if ($rules.Count -gt 0) {
    Emit PASS $rules[0].id $rules[0].name 'global' `
        "There is an activity log alert for Service Health in the subscription."
} else {
    Emit FAIL "/subscriptions/$SUBSCRIPTION_ID" $SUBSCRIPTION_ID 'global' `
        "There is no activity log alert for Service Health in the subscription."
}
