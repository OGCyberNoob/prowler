#!/usr/bin/env bash
# aiservices_account_diagnostic_logging_enabled
# PASS when at least one Azure Monitor diagnostic setting of the account has
# the `Audit` category, or the `audit` / `allLogs` category group, enabled.
# MANUAL when the diagnostic settings cannot be read (as in Prowler).
# One ARM call per account (diagnostic settings are a per-resource extension).
source "${AZCC_LIB:?}/common.sh"

accounts=$(az_tsv cognitiveservices account list --subscription "$SUBSCRIPTION_ID" \
  --query "[].[id, name, location, kind || '']")

# Enabled log entries that carry audit logs (category / categoryGroup compared
# case-insensitively through the common spellings; JMESPath has no lower()).
audit_query="length(value[].logs[] | [?enabled == \`true\` && (
    contains(['audit', 'Audit', 'AUDIT'], category || '')
    || contains(['audit', 'Audit', 'AUDIT', 'allLogs', 'alllogs', 'AllLogs', 'ALLLOGS'], categoryGroup || ''))])"

while IFS="$US" read -r id name loc kind; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  prefix="AI services account ${name} (kind ${kind})"
  if ! count=$(rest_tsv "${ARM_URL}${id}/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview" \
    "$audit_query" 2>/dev/null); then
    emit MANUAL "$id" "$name" "$loc" "${prefix} diagnostic settings could not be read; grant Microsoft.Insights/diagnosticSettings/read (included in Reader) to evaluate audit logging."
  elif [[ "${count:-0}" =~ ^[0-9]+$ ]] && ((count > 0)); then
    emit PASS "$id" "$name" "$loc" "${prefix} has a diagnostic setting that sends audit logs."
  else
    emit FAIL "$id" "$name" "$loc" "${prefix} has no diagnostic setting that sends audit logs."
  fi
done < <(tsv_safe <<<"$accounts")
