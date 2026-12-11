#!/usr/bin/env bash
# apim_threat_detection_llm_jacking
# For every APIM instance whose diagnostic settings send GatewayLogs (or the
# allLogs group) to a Log Analytics workspace, query ApiManagementGatewayLogs
# for the last N minutes (cfg apim_threat_detection_llm_jacking_minutes).
# A caller IP is reported (FAIL) when the share of distinct monitored LLM
# operations it called (cfg apim_threat_detection_llm_jacking_actions) is above
# cfg apim_threat_detection_llm_jacking_threshold. Otherwise one PASS for the
# subscription.
#
# The workspace is queried through the ARM proxy of the Log Analytics query API
# (GET <workspace id>/api/query), a read-only query that needs only ARM
# credentials and works with $ARM_URL in every cloud. Instances whose
# workspace cannot be queried contribute no logs, as in Prowler.
source "${AZCC_LIB:?}/common.sh"

THRESHOLD=$(cfg apim_threat_detection_llm_jacking_threshold 0.1)
MINUTES=$(cfg apim_threat_detection_llm_jacking_minutes 1440)
ACTIONS=$(cfg apim_threat_detection_llm_jacking_actions "ImageGenerations_Create,ChatCompletions_Create,Completions_Create,Embeddings_Create,FineTuning_Jobs_Create,Models_List,Deployments_List,Deployments_Get,Deployments_Create,Deployments_Delete,Messages_Create,Claude_Create,GenerateContent,GenerateText,GenerateImage,Llama_Create,CodeLlama_Create,Gemini_Generate,Claude_Generate,Llama_Generate")
IFS=',' read -r -a action_list <<<"$ACTIONS"
total_actions=${#action_list[@]}

urlencode() {
  python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"
}

instances=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.ApiManagement/service?api-version=2022-08-01" \
  "value[].[id, name]")

pairs=""   # "ip<TAB>operation" lines for monitored operations
while IFS="$US" read -r id name; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  workspace=$(rest_tsv "${ARM_URL}${id}/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview" \
    "value[?properties.workspaceId && properties.logs[?enabled == \`true\` && (category == 'GatewayLogs' || categoryGroup == 'allLogs')]] | [0].properties.workspaceId" \
    2>/dev/null) || workspace=""
  [[ -z "$workspace" || "$workspace" == "None" ]] && continue

  kql="ApiManagementGatewayLogs
| where _ResourceId has '${id}'
| where isnotempty(OperationId) and isnotempty(CallerIpAddress)
| distinct CallerIpAddress, OperationId"
  rows=$(rest_tsv "${ARM_URL}${workspace}/api/query?api-version=2020-08-01&timespan=PT${MINUTES}M&query=$(urlencode "$kql")" \
    "(Tables || tables)[0] | Rows || rows" 2>/dev/null) || {
    echo "azcc: ${CHECK_ID}: could not query workspace ${workspace} for ${name}" >&2
    continue
  }
  while IFS="$US" read -r ip op; do
    [[ -z "${ip:-}" || -z "${op:-}" ]] && continue
    for a in "${action_list[@]}"; do
      if [[ "$op" == "$a" ]]; then pairs+="${ip}"$'\t'"${op}"$'\n'; break; fi
    done
  done < <(tsv_safe <<<"$rows")
done < <(tsv_safe <<<"$instances")

found=0
if [[ -n "$pairs" ]] && (( total_actions > 0 )); then
  # ip <TAB> ratio (rounded to 2 decimals, printed like Python's float str)
  results=$(printf '%s' "$pairs" | sort -u | awk -F'\t' -v total="$total_actions" -v thr="$THRESHOLD" '
    { n[$1]++ }
    END {
      for (ip in n) {
        r = sprintf("%.2f", n[ip] / total)
        if (r + 0 > thr + 0) {
          s = r; sub(/0+$/, "", s); sub(/\.$/, ".0", s)
          print ip "\t" s
        }
      }
    }')
  while IFS="$US" read -r ip ratio; do
    [[ -z "${ip:-}" ]] && continue
    found=1
    emit FAIL "$ip" "$ip" "global" "Potential LLM Jacking attack detected from IP address $ip with an action ratio of $ratio, above the configured threshold of $THRESHOLD."
  done < <(tsv_safe <<<"$results")
fi

if (( ! found )); then
  emit PASS "/subscriptions/${SUBSCRIPTION_ID}" "${SUBSCRIPTION_NAME:-$SUBSCRIPTION_ID}" "global" \
    "No potential LLM Jacking attacks detected across monitored APIM instances in the last ${MINUTES} minutes."
fi
