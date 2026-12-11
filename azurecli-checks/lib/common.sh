#!/usr/bin/env bash
# Shared helpers for azcli-checks check scripts.
#
# Every check script sources this file:
#     source "${AZCC_LIB:?}/common.sh"
#
# Environment provided by the runner:
#   SUBSCRIPTION_ID    subscription being assessed (empty for tenant-scoped checks)
#   SUBSCRIPTION_NAME  display name of that subscription
#   TENANT_ID          tenant id
#   CHECK_ID           id of the running check
#   AZCC_CFG_<KEY>     configuration values (see config/config.json); lists are
#                      comma separated, e.g. AZCC_CFG_DESIRED_VM_SKU_SIZES
#   AZCC_CLOUD         AzureCloud | AzureUSGovernment (| AzureChinaCloud)
#   ARM_URL            ARM endpoint of that cloud, no trailing slash
#                      (https://management.azure.com / https://management.usgovcloudapi.net)
#   GRAPH_URL          Microsoft Graph endpoint, no trailing slash
#                      (https://graph.microsoft.com / https://graph.microsoft.us)
#   AZCC_RESOURCE_GROUPS  comma-separated resource-group filter (empty = all)
#   NEVER hard-code management.azure.com / graph.microsoft.com / core.windows.net
#   in a check: use $ARM_URL / $GRAPH_URL so checks work in Azure Government.
#
# Output contract: a check reports findings ONLY through `emit` / `emit_rows`.
# Each finding is one line on stdout:
#     AZCC<TAB>STATUS<TAB>RESOURCE_ID<TAB>RESOURCE_NAME<TAB>LOCATION<TAB>STATUS_EXTENDED
# STATUS is PASS, FAIL or MANUAL. Anything else a script writes to stdout is
# ignored; diagnostics belong on stderr. A non-zero exit marks the check as ERROR
# (findings already emitted are kept).

set -o errexit -o nounset -o pipefail

: "${SUBSCRIPTION_ID:=}"
: "${SUBSCRIPTION_NAME:=}"
: "${TENANT_ID:=}"
: "${CHECK_ID:=unknown}"
: "${GRAPH_URL:=https://graph.microsoft.com}"
: "${ARM_URL:=https://management.azure.com}"

export AZURE_CORE_ONLY_SHOW_ERRORS=1
export AZURE_CORE_NO_COLOR=1
export AZURE_CORE_COLLECT_TELEMETRY=0
# never let a check auto-install an az extension on the client machine
export AZURE_EXTENSION_USE_DYNAMIC_INSTALL=no

_azcc_clean() {
  # Strip tabs/newlines and turn az's tsv "None" (null) into an empty string.
  local v="${1//$'\t'/ }"
  v="${v//$'\r'/}"
  v="${v//$'\n'/ }"
  [[ "$v" == "None" ]] && v=""
  printf '%s' "$v"
}

# emit STATUS RESOURCE_ID RESOURCE_NAME LOCATION MESSAGE
emit() {
  local status="${1:-}" rid="${2:-}" rname="${3:-}" loc="${4:-}" msg="${5:-}"
  case "$status" in
    PASS | FAIL | MANUAL) ;;
    *)
      echo "azcc: ${CHECK_ID}: invalid status '${status}' for '${rname}'" >&2
      return 1
      ;;
  esac
  printf 'AZCC\t%s\t%s\t%s\t%s\t%s\n' "$status" "$(_azcc_clean "$rid")" \
    "$(_azcc_clean "$rname")" "$(_azcc_clean "$loc")" "$(_azcc_clean "$msg")"
}

# emit_rows: read tab-separated rows "STATUS ID NAME LOCATION MESSAGE" from stdin
# (typically `az ... --query "[].[status, id, name, location, message]" -o tsv`).
emit_rows() {
  local status rid rname loc msg
  while IFS=$'\037' read -r status rid rname loc msg || [[ -n "${status:-}" ]]; do
    [[ -z "${status:-}" ]] && continue
    emit "$status" "$rid" "$rname" "$loc" "$msg"
  done < <(tsv_safe)
}

# US: ASCII unit separator. bash `read` with IFS=$'\t' collapses consecutive
# tabs (tab is whitespace), so an EMPTY middle column shifts every field after
# it. Pipe tsv through `tsv_safe` and read with IFS="$US" to keep empty fields:
#     while IFS="$US" read -r id name loc; do ...; done < <(az_tsv ... | tsv_safe)
US=$'\037'
tsv_safe() {
  tr '\t' '\037'
}

# az: wraps the real Azure CLI for every check that sources this file, retrying
# transient failures (throttling, 5xx, timeouts) with exponential backoff.
# AZCC_RETRIES (default 3) sets the number of retries; 0 disables them.
# stdout and stderr are passed through unchanged, as is the exit code.
_AZCC_TRANSIENT='Internal Server Error|TooManyRequests|Too Many Requests|\b429\b|\b50[0234]\b|Service Unavailable|Bad Gateway|Gateway Time-?out|timed out|Connection (reset|aborted)|RetryableError|ServerTimeout'
az() {
  local attempt=0 max="${AZCC_RETRIES:-3}" out rc errf
  errf=$(mktemp)
  while :; do
    if out=$(command az "$@" 2>"$errf"); then rc=0; else rc=$?; fi
    if ((rc == 0 || attempt >= max)) || ! grep -qiE "$_AZCC_TRANSIENT" "$errf"; then
      break
    fi
    attempt=$((attempt + 1))
    echo "azcc: ${CHECK_ID}: transient az error, retry ${attempt}/${max}" >&2
    sleep $((2 ** attempt))
  done
  [[ -n "$out" ]] && printf '%s\n' "$out"
  cat "$errf" >&2
  rm -f "$errf"
  return "$rc"
}

# az_tsv ARGS...: run az with tsv output; on failure print the az error and exit.
az_tsv() {
  az "$@" --only-show-errors -o tsv
}

# az_tsv_soft ARGS...: like az_tsv but never fails; prints nothing on error.
# Use for per-resource lookups where one inaccessible resource should not
# abort the whole check (caller decides the status).
az_tsv_soft() {
  az "$@" --only-show-errors -o tsv 2>/dev/null || true
}

# sub_args: the --subscription argument for the current subscription.
sub_args() {
  if [[ -n "$SUBSCRIPTION_ID" ]]; then
    printf -- '--subscription\n%s\n' "$SUBSCRIPTION_ID"
  fi
}

# rest_rows URL ROWS_QUERY [VALUE_KEY] [NEXT_KEY]
# GET a paged REST collection (ARM or Microsoft Graph) with `az rest` and print
# the rows produced by ROWS_QUERY (a JMESPath projection over VALUE_KEY, e.g.
# "value[].[id, displayName]") as tsv, following every next link.
rest_rows() {
  local url="$1" rows_query="$2" next_key="${4:-}"
  if [[ -z "$next_key" ]]; then
    if [[ "$url" == "$GRAPH_URL"* ]]; then next_key='@odata.nextLink'; else next_key='nextLink'; fi
  fi
  local query="[[['__AZCC_NEXT__', \"${next_key}\"]], ${rows_query}][]"
  local out next line
  while [[ -n "$url" ]]; do
    # explicit `|| return 1`: errexit is ignored when the caller uses if/||/!
    out=$(az rest --method get --url "$url" --query "$query" --only-show-errors -o tsv) || return 1
    next=""
    while IFS= read -r line; do
      if [[ "$line" == __AZCC_NEXT__* ]]; then
        next="${line#__AZCC_NEXT__}"
        next="${next#$'\t'}"
        [[ "$next" == "None" ]] && next=""
      elif [[ -n "$line" ]]; then
        printf '%s\n' "$line"
      fi
    done <<<"$out"
    url="$next"
  done
}

# rest_tsv URL QUERY: single (non-paged) GET returning tsv.
rest_tsv() {
  az rest --method get --url "$1" --query "$2" --only-show-errors -o tsv
}

# graph_rows PATH ROWS_QUERY: rest_rows against Microsoft Graph, e.g.
#   graph_rows "/v1.0/users?\$select=id,displayName" "value[].[id, displayName]"
graph_rows() {
  rest_rows "${GRAPH_URL}${1}" "$2" "value" '@odata.nextLink'
}

# arm_rows PATH ROWS_QUERY: rest_rows against ARM (PATH includes api-version).
arm_rows() {
  rest_rows "${ARM_URL}${1}" "$2" "value" 'nextLink'
}

# --- config ----------------------------------------------------------------

# cfg KEY [DEFAULT]: configuration value (lists are comma separated).
cfg() {
  local var="AZCC_CFG_${1^^}"
  printf '%s' "${!var:-${2:-}}"
}

# cfg_contains KEY VALUE: true if VALUE is one of the comma-separated items of KEY.
cfg_contains() {
  local item
  IFS=',' read -r -a _items <<<"$(cfg "$1")"
  for item in "${_items[@]}"; do
    [[ "${item,,}" == "${2,,}" ]] && return 0
  done
  return 1
}

# --- small evaluation helpers (for logic JMESPath cannot express) -------------

_epoch() {
  # ISO-8601 or epoch seconds -> epoch seconds. GNU date, python3 fallback.
  local v="$1"
  [[ -z "$v" || "$v" == "None" ]] && return 1
  [[ "$v" =~ ^[0-9]+$ ]] && { printf '%s' "$v"; return 0; }
  date -u -d "$v" +%s 2>/dev/null && return 0
  python3 -c 'import sys,datetime as d; s=sys.argv[1].replace("Z","+00:00"); t=d.datetime.fromisoformat(s); t=t if t.tzinfo else t.replace(tzinfo=d.timezone.utc); print(int(t.timestamp()))' "$v"
}

# days_since ISO_DATE -> whole days elapsed (empty + status 1 if unparsable)
days_since() {
  local e
  e=$(_epoch "$1") || return 1
  printf '%s' $(((($(date -u +%s)) - e) / 86400))
}

# days_until ISO_DATE -> whole days remaining (negative when in the past)
days_until() {
  local e
  e=$(_epoch "$1") || return 1
  printf '%s' $(((e - $(date -u +%s)) / 86400))
}

# version_ge A B: true if version A >= version B (dotted numeric compare).
version_ge() {
  [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" == "$2" ]]
}

# is_true VALUE: true for az's tsv booleans ("True"/"true").
is_true() {
  [[ "${1,,}" == "true" ]]
}

# rg_from_id RESOURCE_ID -> resource group name (empty if none)
rg_from_id() {
  local lower="${1,,}"
  [[ "$lower" == */resourcegroups/* ]] || return 0
  local rest="${lower#*/resourcegroups/}"
  local start=$((${#1} - ${#rest}))
  rest="${1:$start}"
  printf '%s' "${rest%%/*}"
}

# --- resource-group scoping ---------------------------------------------------
# AZCC_RESOURCE_GROUPS: comma-separated resource groups selected by the user
# (empty = all). The runner also filters findings by resource id, so honouring
# this in a script is an optimisation, not a requirement.

# rg_selected RESOURCE_GROUP_OR_ID: true if no RG filter is set, or it matches.
rg_selected() {
  [[ -z "${AZCC_RESOURCE_GROUPS:-}" ]] && return 0
  local rg="$1" item
  [[ "$rg" == /* ]] && rg=$(rg_from_id "$rg")
  IFS=',' read -r -a _rgs <<<"$AZCC_RESOURCE_GROUPS"
  for item in "${_rgs[@]}"; do
    [[ "${item,,}" == "${rg,,}" ]] && return 0
  done
  return 1
}

# for_each_rg: print the selected resource groups of the subscription, one per line.
for_each_rg() {
  if [[ -n "${AZCC_RESOURCE_GROUPS:-}" ]]; then
    tr ',' '\n' <<<"$AZCC_RESOURCE_GROUPS"
  else
    az_tsv group list --subscription "$SUBSCRIPTION_ID" --query "[].name"
  fi
}
