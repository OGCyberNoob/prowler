#!/usr/bin/env bash
# defender_attack_path_notifications_properly_configured
# PASS for each security contact configuration whose 'AttackPath' notification
# source has a minimalRiskLevel at or below the configured threshold
# (config: defender_attack_path_minimal_risk_level, default High; order
# Low < Medium < High < Critical). FAIL when unset or above the threshold.
# Uses the same securityContacts REST api-version as Prowler (2023-12-01-preview).
source "${AZCC_LIB:?}/common.sh"

risk_index() {
  case "$1" in
    Low) echo 0 ;; Medium) echo 1 ;; High) echo 2 ;; Critical) echo 3 ;; *) echo -1 ;;
  esac
}

min_level=$(cfg defender_attack_path_minimal_risk_level High)
min_idx=$(risk_index "$min_level")
(( min_idx < 0 )) && min_idx=2

rows=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Security/securityContacts?api-version=2023-12-01-preview" "value[].[
  id || '', name || 'Security Contact',
  (properties.notificationsSources || \`[]\`)[?sourceType=='AttackPath' && minimalRiskLevel != null].minimalRiskLevel | [-1] || ''
]")

while IFS="$US" read -r cid cname level; do
  [[ -z "${cid:-}${cname:-}" ]] && continue
  [[ "${level:-}" == "None" ]] && level=""
  idx=$(risk_index "$level")
  if (( idx < 0 )); then
    emit FAIL "$cid" "$cname" "global" \
      "Attack path notifications are not enabled for security contact $cname."
  elif (( idx <= min_idx )); then
    emit PASS "$cid" "$cname" "global" \
      "Attack path notifications are enabled with minimal risk level $level for security contact $cname."
  else
    emit FAIL "$cid" "$cname" "global" \
      "Attack path notifications are enabled with minimal risk level $level for security contact $cname."
  fi
done < <(tsv_safe <<<"$rows")
