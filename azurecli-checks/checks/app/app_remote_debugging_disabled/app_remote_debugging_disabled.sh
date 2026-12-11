#!/usr/bin/env bash
# app_remote_debugging_disabled
# Web apps (kind app*): PASS when siteConfig remoteDebuggingEnabled is false.
# Apps whose configuration cannot be read are skipped (as in Prowler).
source "${AZCC_LIB:?}/common.sh"

apps=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" \
  "value[?starts_with(kind || 'app', 'app')].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  st=$(rest_tsv "${ARM_URL}${id}/config/web?api-version=2023-12-01" \
    "(properties.remoteDebuggingEnabled == \`true\` && 'FAIL') || 'PASS'" 2>/dev/null) || continue
  case "$st" in
    PASS) emit PASS "$id" "$name" "$loc" "Remote debugging is disabled for app '$name'." ;;
    FAIL) emit FAIL "$id" "$name" "$loc" "Remote debugging is enabled for app '$name'." ;;
  esac
done < <(tsv_safe <<<"$apps")
