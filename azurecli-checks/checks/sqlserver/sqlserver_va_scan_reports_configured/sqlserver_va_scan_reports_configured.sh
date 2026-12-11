#!/usr/bin/env bash
# sqlserver_va_scan_reports_configured
# PASS when vulnerability assessment is enabled and scan reports go to subscription admins or to at least one email address.
# Source: server vulnerability assessment (vulnerabilityAssessments/default) via ARM;
# "enabled" means a storageContainerPath is configured (classic VA). Servers using
# the newer express-configuration VA have no storage path and report FAIL, as in Prowler.
source "${AZCC_LIB:?}/common.sh"

servers=$(az_tsv sql server list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

rc=0
while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if ! va=$(rest_tsv "${ARM_URL}${id}/vulnerabilityAssessments/default?api-version=2021-11-01" \
    "[[to_string(properties.storageContainerPath != null), to_string(properties.recurringScans.isEnabled || \`false\`), to_string(properties.recurringScans.emailSubscriptionAdmins || \`false\`), length(properties.recurringScans.emails || \`[]\`), properties.storageContainerPath || '']]"); then
    echo "azcc: could not read vulnerability assessment of SQL server ${name}" >&2
    rc=1
    continue
  fi
  # path is the last column: tab is IFS whitespace, so an empty field must not precede others.
  IFS="$US" read -r has_path scans admins emails path < <(tsv_safe <<<"$va")
  if [[ -z "$path" ]]; then
    emit FAIL "$id" "$name" "$loc" "SQL Server ${name} has vulnerability assessment disabled."
  elif is_true "$admins" || { [[ "${emails:-0}" =~ ^[0-9]+$ ]] && ((emails > 0)); }; then
    emit PASS "$id" "$name" "$loc" "SQL Server ${name} has vulnerability assessment enabled and scan reports configured."
  else
    emit FAIL "$id" "$name" "$loc" "SQL Server ${name} has vulnerability assessment enabled but no scan reports configured."
  fi
done < <(tsv_safe <<<"$servers")
exit "$rc"
