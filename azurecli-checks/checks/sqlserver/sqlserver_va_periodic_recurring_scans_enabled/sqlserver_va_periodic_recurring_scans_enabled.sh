#!/usr/bin/env bash
# sqlserver_va_periodic_recurring_scans_enabled
# PASS when vulnerability assessment is enabled with periodic recurring scans.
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
  elif is_true "$scans"; then
    emit PASS "$id" "$name" "$loc" "SQL Server ${name} has periodic recurring scans enabled."
  else
    emit FAIL "$id" "$name" "$loc" "SQL Server ${name} has vulnerability assessment enabled but no recurring scans."
  fi
done < <(tsv_safe <<<"$servers")
exit "$rc"
