# monitor_alert_delete_policy_assignment
# PASS when an enabled activity log alert rule has an allOf condition
# operationName == Microsoft.Authorization/policyAssignments/delete
# (Prowler: monitor/lib/monitor_alerts.check_alert_rule). The first matching
# rule is reported; otherwise one FAIL finding for the subscription.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
value[?enabled == `true` && length((condition.allOf || `[]`)[?(field == 'operationName' && equals == 'Microsoft.Authorization/policyAssignments/delete')]) > `0`].{id: id, name: name}
'@
$rules = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Insights/activityLogAlerts?api-version=2020-10-01" $q)

if ($rules.Count -gt 0) {
    Emit PASS $rules[0].id $rules[0].name 'global' `
        "There is an alert configured for deleting policy assignment in the subscription."
} else {
    Emit FAIL "/subscriptions/$SUBSCRIPTION_ID" $SUBSCRIPTION_ID 'global' `
        "There is not an alert for deleting policy assignment in the subscription."
}
