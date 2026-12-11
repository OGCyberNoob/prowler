#!/usr/bin/env bash
# defender_ensure_notify_alerts_severity_is_high
# PASS for each security contact configuration whose 'Alert' notification
# source has a minimalSeverity set and lower than Critical (High/Medium/Low).
# Uses the same securityContacts REST api-version as Prowler (2023-12-01-preview).
source "${AZCC_LIB:?}/common.sh"

rows=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Security/securityContacts?api-version=2023-12-01-preview" "value[].[
  id || '', name || 'Security Contact',
  (properties.notificationsSources || \`[]\`)[?sourceType=='Alert' && minimalSeverity != null].minimalSeverity | [-1] || ''
]")

while IFS="$US" read -r cid cname sev; do
  [[ -z "${cid:-}${cname:-}" ]] && continue
  [[ "${sev:-}" == "None" ]] && sev=""
  if [[ -n "$sev" && "$sev" != "Critical" ]]; then
    emit PASS "$cid" "$cname" "global" \
      "Notifications are enabled for alerts with a minimum severity of high or lower ($sev)."
  else
    emit FAIL "$cid" "$cname" "global" \
      "Notifications are not enabled for alerts with a minimum severity of high or lower."
  fi
done < <(tsv_safe <<<"$rows")
