#!/usr/bin/env bash
# monitor_alert_delete_nsg
# PASS when an enabled activity log alert rule has an allOf condition
# operationName == Microsoft.Network/networkSecurityGroups/delete Microsoft.ClassicNetwork/networkSecurityGroups/delete
# (Prowler: monitor/lib/monitor_alerts.check_alert_rule). The first matching
# rule is reported; otherwise one FAIL finding for the subscription.
source "${AZCC_LIB:?}/common.sh"

rule=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Insights/activityLogAlerts?api-version=2020-10-01" \
  "value[?enabled == \`true\` && length((condition.allOf || \`[]\`)[?(field == 'operationName' && equals == 'Microsoft.Network/networkSecurityGroups/delete') || (field == 'operationName' && equals == 'Microsoft.ClassicNetwork/networkSecurityGroups/delete')]) > \`0\`].[id, name]")
rule="${rule%%$'\n'*}"

if [[ -n "$rule" ]]; then
  IFS="$US" read -r rule_id rule_name < <(tsv_safe <<<"$rule")
  emit PASS "$rule_id" "$rule_name" "global" \
    "There is an alert configured for deleting Network Security Groups in the subscription."
else
  emit FAIL "/subscriptions/${SUBSCRIPTION_ID}" "$SUBSCRIPTION_ID" "global" \
    "There is not an alert for deleting Network Security Groups in the subscription."
fi
