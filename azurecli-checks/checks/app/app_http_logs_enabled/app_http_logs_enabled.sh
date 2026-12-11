#!/usr/bin/env bash
# app_http_logs_enabled
# Web apps (kind app*, not functionapp): PASS when a diagnostic setting has the
# AppServiceHTTPLogs category or the allLogs category group enabled.
# Diagnostic settings are read per app via ARM.
source "${AZCC_LIB:?}/common.sh"

apps=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" \
  "value[?starts_with(kind || 'app', 'app') && !contains(kind || '', 'functionapp')].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  # One row per diagnostic setting: name, and the first matching enabled log
  # entry ('AppServiceHTTPLogs' category, 'allLogs' group, or 'None').
  settings=$(arm_rows "${id}/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview" \
    "value[].[name, (properties.logs[?enabled == \`true\` && (category == 'AppServiceHTTPLogs' || categoryGroup == 'allLogs')] | [0].category) || ((properties.logs[?enabled == \`true\` && (category == 'AppServiceHTTPLogs' || categoryGroup == 'allLogs')] | [0].categoryGroup) || 'None')]" \
    2>/dev/null) || {
    emit MANUAL "$id" "$name" "$loc" "Could not read the diagnostic settings of app $name."
    continue
  }
  status="FAIL"
  msg="App $name does not have a diagnostic setting."
  while IFS="$US" read -r ds_name match; do
    [[ -z "${ds_name:-}" ]] && continue
    case "$match" in
      AppServiceHTTPLogs)
        status="PASS"; msg="App $name has HTTP Logs enabled in diagnostic setting $ds_name."; break ;;
      allLogs)
        status="PASS"; msg="App $name has allLogs category group which includes HTTP Logs enabled in diagnostic setting $ds_name."; break ;;
      *)
        msg="App $name does not have HTTP Logs enabled in diagnostic setting $ds_name." ;;
    esac
  done < <(tsv_safe <<<"$settings")
  emit "$status" "$id" "$name" "$loc" "$msg"
done < <(tsv_safe <<<"$apps")
