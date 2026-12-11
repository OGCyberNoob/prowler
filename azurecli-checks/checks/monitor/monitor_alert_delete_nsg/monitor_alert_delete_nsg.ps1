# monitor_alert_delete_nsg
# PASS when an enabled activity log alert rule has an allOf condition
# operationName == Microsoft.Network/networkSecurityGroups/delete Microsoft.ClassicNetwork/networkSecurityGroups/delete
# (Prowler: monitor/lib/monitor_alerts.check_alert_rule). The first matching
# rule is reported; otherwise one FAIL finding for the subscription.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
value[?enabled == `true` && length((condition.allOf || `[]`)[?(field == 'operationName' && equals == 'Microsoft.Network/networkSecurityGroups/delete') || (field == 'operationName' && equals == 'Microsoft.ClassicNetwork/networkSecurityGroups/delete')]) > `0`].{id: id, name: name}
'@
$rules = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Insights/activityLogAlerts?api-version=2020-10-01" $q)

if ($rules.Count -gt 0) {
    Emit PASS $rules[0].id $rules[0].name 'global' `
        "There is an alert configured for deleting Network Security Groups in the subscription."
} else {
    Emit FAIL "/subscriptions/$SUBSCRIPTION_ID" $SUBSCRIPTION_ID 'global' `
        "There is not an alert for deleting Network Security Groups in the subscription."
}
