#!/usr/bin/env bash
# network_flow_log_captured_sent
# For every Network Watcher: FAIL when it has no flow logs, when a flow log is
# disabled, or when an enabled flow log does not send Traffic Analytics to a
# Log Analytics workspace. The first failing flow log decides the message.
# Flow logs are read through ARM (no extension, no --location needed).
source "${AZCC_LIB:?}/common.sh"

# _arm_rows_soft PATH ROWS_QUERY: like arm_rows, but returns 1 (az error text in
# $_ARM_ERR_FILE) instead of exiting; a 404 counts as an empty collection.
_arm_rows_soft() {
  local url="${ARM_URL}${1}" query="[[['__AZCC_NEXT__', nextLink]], ${2}][]" out line next
  local err
  while [[ -n "$url" ]]; do
    if ! out=$(az rest --method get --url "$url" --query "$query" --only-show-errors -o tsv 2>"$_ARM_ERR_FILE" </dev/null); then
      err=$(<"$_ARM_ERR_FILE")
      [[ "$err" == *NotFound* ]] && return 0
      return 1
    fi
    next=""
    while IFS= read -r line; do
      if [[ "$line" == __AZCC_NEXT__* ]]; then
        next="${line#__AZCC_NEXT__}"; next="${next#$'\t'}"
        [[ "$next" == "None" ]] && next=""
      elif [[ -n "$line" ]]; then
        printf '%s\n' "$line"
      fi
    done <<<"$out"
    url="$next"
  done
}
_ARM_ERR_FILE=$(mktemp)
trap 'rm -f "$_ARM_ERR_FILE"' EXIT

watchers=$(az_tsv network watcher list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

while IFS="$US" read -r nw_id nw_name nw_loc; do
  [[ -z "${nw_id:-}" ]] && continue
  rg_selected "$nw_id" || continue
  if ! flow_logs=$(_arm_rows_soft "${nw_id}/flowLogs?api-version=2024-05-01" "value[].[
      (properties.enabled == \`true\` && 'true') || 'false',
      (properties.flowAnalyticsConfiguration.networkWatcherFlowAnalyticsConfiguration.enabled == \`true\`
        && properties.flowAnalyticsConfiguration.networkWatcherFlowAnalyticsConfiguration.workspaceResourceId
        && 'true') || 'false'
    ]"); then
    emit MANUAL "$nw_id" "$nw_name" "$nw_loc" "Network Watcher ${nw_name} flow logs could not be listed: $(tr "\n" " " <"$_ARM_ERR_FILE")"
    continue
  fi
  if [[ -z "$flow_logs" ]]; then
    emit FAIL "$nw_id" "$nw_name" "$nw_loc" "Network Watcher ${nw_name} has no flow logs"
    continue
  fi
  status=PASS
  msg="Network Watcher ${nw_name} has flow logs that are captured and sent to Log Analytics workspace"
  while IFS="$US" read -r enabled analytics; do
    [[ -z "${enabled:-}" ]] && continue
    if [[ "$enabled" != "true" ]]; then
      status=FAIL msg="Network Watcher ${nw_name} has flow logs disabled"
      break
    elif [[ "$analytics" != "true" ]]; then
      status=FAIL msg="Network Watcher ${nw_name} has enabled flow logs that are not configured to send traffic analytics to a Log Analytics workspace"
      break
    fi
  done < <(tsv_safe <<<"$flow_logs")
  emit "$status" "$nw_id" "$nw_name" "$nw_loc" "$msg"
done < <(tsv_safe <<<"$watchers")
