#!/usr/bin/env bash
# network_application_gateway_waf_enabled
# Every Application Gateway must have an enabled WAF policy associated
# (firewallPolicy -> ApplicationGatewayWebApplicationFirewallPolicies
# policySettings.state == Enabled).
#   PASS   policy associated and enabled
#   FAIL   policy disabled / legacy WAF configuration only / no policy
#   MANUAL policy state unknown (policy not found or unrecognised state)
# When WAF policies cannot be listed or read (other than 404), one MANUAL
# finding is reported for the subscription and the affected gateways get no
# finding of their own, as in Prowler. If the gateways themselves cannot be
# listed the check errors (Prowler: MANUAL for the subscription).
source "${AZCC_LIB:?}/common.sh"

WAF_API="api-version=2024-05-01"
_ERR_FILE=$(mktemp)
trap 'rm -f "$_ERR_FILE"' EXIT

gateways=$(az_tsv network application-gateway list --subscription "$SUBSCRIPTION_ID" --query "[].[
  id, name, location, firewallPolicy.id || '-',
  (webApplicationFirewallConfiguration.enabled == \`true\` && 'true') || 'false'
]")
[[ -z "$gateways" ]] && exit 0

declare -A policy_state=()   # casefolded policy id -> state ('-' = unknown)
declare -A read_failed=()    # casefolded policy id -> 1 when the read failed (not 404)
policies_unlisted=0

needs_policies=0
while IFS="$US" read -r _ _ _ pid _; do
  [[ -n "${pid:-}" && "$pid" != "-" ]] && needs_policies=1
done < <(tsv_safe <<<"$gateways")

if (( needs_policies )); then
  # List the subscription's WAF policies once (paged, soft on error).
  url="${ARM_URL}/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies?${WAF_API}"
  while [[ -n "$url" ]]; do
    if ! out=$(az rest --method get --url "$url" --only-show-errors -o tsv 2>"$_ERR_FILE" \
      --query "[[['__AZCC_NEXT__', nextLink]], value[].[id, properties.policySettings.state || '-']][]"); then
      echo "azcc: ${CHECK_ID}: WAF policies could not be listed: $(<"$_ERR_FILE")" >&2
      policies_unlisted=1
      break
    fi
    url=""
    while IFS="$US" read -r pid pstate; do
      [[ -z "${pid:-}" ]] && continue
      if [[ "$pid" == __AZCC_NEXT__ ]]; then
        [[ "${pstate:-None}" != "None" && "$pstate" != "-" ]] && url="$pstate"
        continue
      fi
      policy_state["${pid,,}"]="$pstate"
    done < <(tsv_safe <<<"$out")
  done
fi

# policy_enabled POLICY_ID -> prints true / false / unknown
policy_enabled() {
  local pid="$1" key="${1,,}" state re
  if [[ -z "${policy_state[$key]+x}" ]]; then
    # Not listed: read it by id, only if it is a WAF policy id in this subscription.
    re='^/subscriptions/([^/]+)/resourcegroups/[^/]+/providers/microsoft\.network/applicationgatewaywebapplicationfirewallpolicies/[^/]+$'
    if [[ "$key" =~ $re && "${BASH_REMATCH[1]}" == "${SUBSCRIPTION_ID,,}" ]]; then
      if state=$(az rest --method get --url "${ARM_URL}${pid}?${WAF_API}" --only-show-errors -o tsv \
        --query "properties.policySettings.state || '-'" 2>"$_ERR_FILE" </dev/null); then
        policy_state[$key]="${state:--}"
      else
        [[ "$(<"$_ERR_FILE")" == *NotFound* ]] || read_failed[$key]=1
        policy_state[$key]="-"
      fi
    else
      policy_state[$key]="-"
    fi
  fi
  case "${policy_state[$key],,}" in
    enabled) echo true ;;
    disabled) echo false ;;
    *) echo unknown ;;
  esac
}

# First pass: resolve every gateway's policy state (in this shell, so the
# cache is kept) and find the gateways covered by the subscription MANUAL.
declare -A gw_policy=()
skipped=0
while IFS="$US" read -r gw_id gw_name gw_loc pid legacy; do
  [[ -z "${gw_id:-}" || "$pid" == "-" ]] && continue
  policy_enabled "$pid" >/dev/null   # fills the cache (no subshell)
  s=$(policy_enabled "$pid")
  if [[ "$s" == unknown ]] && (( policies_unlisted )) || [[ "$s" == unknown && -n "${read_failed[${pid,,}]:-}" ]]; then
    gw_policy[$gw_id]=skip
    skipped=1
  else
    gw_policy[$gw_id]=$s
  fi
done < <(tsv_safe <<<"$gateways")

if (( skipped )); then
  emit MANUAL "/subscriptions/${SUBSCRIPTION_ID}" "$SUBSCRIPTION_ID" "global" \
    "Cannot evaluate the WAF policy association of the Application Gateways in the subscription: the WAF policies associated with them could not be listed or read completely. Verify that Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/read (included in Reader) is granted to the scanning identity."
fi

while IFS="$US" read -r gw_id gw_name gw_loc pid legacy; do
  [[ -z "${gw_id:-}" ]] && continue
  prefix="Application Gateway ${gw_name}"
  if [[ "$pid" != "-" ]]; then
    case "${gw_policy[$gw_id]}" in
      skip) continue ;;
      true) emit PASS "$gw_id" "$gw_name" "$gw_loc" "${prefix} has an enabled WAF policy associated." ;;
      false) emit FAIL "$gw_id" "$gw_name" "$gw_loc" "${prefix} has a WAF policy associated, but the policy is disabled." ;;
      *) emit MANUAL "$gw_id" "$gw_name" "$gw_loc" "${prefix} has a WAF policy associated, but the state of that policy could not be determined." ;;
    esac
  elif [[ "$legacy" == "true" ]]; then
    emit FAIL "$gw_id" "$gw_name" "$gw_loc" "${prefix} uses the legacy WAF configuration instead of a WAF policy."
  else
    emit FAIL "$gw_id" "$gw_name" "$gw_loc" "${prefix} has no gateway-level WAF policy associated."
  fi
done < <(tsv_safe <<<"$gateways")
