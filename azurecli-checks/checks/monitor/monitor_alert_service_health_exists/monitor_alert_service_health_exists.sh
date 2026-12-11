#!/usr/bin/env bash
# monitor_alert_service_health_exists
# PASS when an enabled activity log alert rule has, in its allOf condition,
# category == ServiceHealth and properties.incidentType == Incident.
# The first matching rule is reported; otherwise one FAIL for the subscription.
source "${AZCC_LIB:?}/common.sh"

rule=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Insights/activityLogAlerts?api-version=2020-10-01" \
  "value[?enabled == \`true\`
         && length((condition.allOf || \`[]\`)[?field == 'category' && equals == 'ServiceHealth']) > \`0\`
         && length((condition.allOf || \`[]\`)[?field == 'properties.incidentType' && equals == 'Incident']) > \`0\`
        ].[id, name]")
rule="${rule%%$'\n'*}"

if [[ -n "$rule" ]]; then
  IFS="$US" read -r rule_id rule_name < <(tsv_safe <<<"$rule")
  emit PASS "$rule_id" "$rule_name" "global" \
    "There is an activity log alert for Service Health in the subscription."
else
  emit FAIL "/subscriptions/${SUBSCRIPTION_ID}" "$SUBSCRIPTION_ID" "global" \
    "There is no activity log alert for Service Health in the subscription."
fi
