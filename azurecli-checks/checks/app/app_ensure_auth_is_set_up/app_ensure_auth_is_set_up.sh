#!/usr/bin/env bash
# app_ensure_auth_is_set_up
# Web apps (kind app*): PASS when App Service Authentication (authsettingsV2
# platform.enabled) is on. Read per app via ARM (az webapp auth needs an extension).
source "${AZCC_LIB:?}/common.sh"

apps=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" \
  "value[?starts_with(kind || 'app', 'app')].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  st=$(rest_tsv "${ARM_URL}${id}/config/authsettingsV2?api-version=2023-12-01" \
    "(properties.platform.enabled == \`true\` && 'PASS') || 'FAIL'" 2>/dev/null) || st=""
  case "$st" in
    PASS) emit PASS "$id" "$name" "$loc" "Authentication is set up for app '$name'." ;;
    FAIL) emit FAIL "$id" "$name" "$loc" "Authentication is not set up for app '$name'." ;;
    *) emit MANUAL "$id" "$name" "$loc" "Could not read the authentication settings of app '$name'." ;;
  esac
done < <(tsv_safe <<<"$apps")
