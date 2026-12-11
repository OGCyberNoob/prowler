#!/usr/bin/env bash
# app_function_remote_debugging_disabled
# Function apps (kind functionapp*): PASS when siteConfig remoteDebuggingEnabled
# is false. Functions whose configuration (or the flag) is unavailable are
# skipped, as in Prowler.
source "${AZCC_LIB:?}/common.sh"

functions=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" \
  "value[?starts_with(kind || '', 'functionapp')].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  rd=$(rest_tsv "${ARM_URL}${id}/config/web?api-version=2023-12-01" "properties.remoteDebuggingEnabled" 2>/dev/null) || continue
  case "$rd" in
    True | true) emit FAIL "$id" "$name" "$loc" "Function $name has remote debugging enabled." ;;
    False | false) emit PASS "$id" "$name" "$loc" "Function $name has remote debugging disabled." ;;
  esac
done < <(tsv_safe <<<"$functions")
