#!/usr/bin/env bash
# app_function_ftps_deployment_disabled
# Function apps (kind functionapp*): PASS only when siteConfig ftpsState is
# Disabled. If the configuration cannot be read the state is unknown and the
# finding is FAIL ("FTP or FTPS"), as in Prowler.
source "${AZCC_LIB:?}/common.sh"

functions=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" \
  "value[?starts_with(kind || '', 'functionapp')].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  ftps=$(rest_tsv "${ARM_URL}${id}/config/web?api-version=2023-12-01" "properties.ftpsState" 2>/dev/null) || ftps=""
  case "$ftps" in
    Disabled) emit PASS "$id" "$name" "$loc" "Function $name has FTP and FTPS deployment disabled." ;;
    AllAllowed) emit FAIL "$id" "$name" "$loc" "Function $name has FTP deployment enabled." ;;
    FtpsOnly) emit FAIL "$id" "$name" "$loc" "Function $name has FTPS deployment enabled." ;;
    *) emit FAIL "$id" "$name" "$loc" "Function $name has FTP or FTPS deployment enabled." ;;
  esac
done < <(tsv_safe <<<"$functions")
