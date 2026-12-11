#!/usr/bin/env bash
# app_ensure_using_http20
# Web apps (kind app*): PASS when siteConfig http20Enabled is true.
# az webapp list does not return siteConfig, so config/web is read per app (ARM).
source "${AZCC_LIB:?}/common.sh"

apps=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" \
  "value[?starts_with(kind || 'app', 'app')].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  st=$(rest_tsv "${ARM_URL}${id}/config/web?api-version=2023-12-01" \
    "(properties.http20Enabled == \`true\` && 'PASS') || 'FAIL'" 2>/dev/null) || st=""
  case "$st" in
    PASS) emit PASS "$id" "$name" "$loc" "HTTP/2.0 is enabled for app '$name'." ;;
    FAIL) emit FAIL "$id" "$name" "$loc" "HTTP/2.0 is not enabled for app '$name'." ;;
    *) emit MANUAL "$id" "$name" "$loc" "Could not read the configuration of app '$name'." ;;
  esac
done < <(tsv_safe <<<"$apps")
