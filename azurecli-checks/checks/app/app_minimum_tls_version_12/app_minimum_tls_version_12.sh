#!/usr/bin/env bash
# app_minimum_tls_version_12
# Web apps (kind app*): PASS when siteConfig minTlsVersion is 1.2 or 1.3
# (hard-coded in Prowler, not taken from config).
source "${AZCC_LIB:?}/common.sh"

apps=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" \
  "value[?starts_with(kind || 'app', 'app')].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  tls=$(rest_tsv "${ARM_URL}${id}/config/web?api-version=2023-12-01" \
    "properties.minTlsVersion || 'None'" 2>/dev/null) || tls="__ERR__"
  case "$tls" in
    1.2 | 1.3) emit PASS "$id" "$name" "$loc" "Minimum TLS version is set to $tls for app '$name'." ;;
    __ERR__ | "") emit MANUAL "$id" "$name" "$loc" "Could not read the configuration of app '$name'." ;;
    *) emit FAIL "$id" "$name" "$loc" "Minimum TLS version is not set to 1.2 for app '$name'." ;;
  esac
done < <(tsv_safe <<<"$apps")
