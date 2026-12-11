#!/usr/bin/env bash
# network_watcher_enabled
# As in Prowler, every location returned by the subscription's
# list-locations API must have a Network Watcher. FAIL (one finding for the
# subscription) listing the missing locations; otherwise PASS per watcher.
source "${AZCC_LIB:?}/common.sh"

locations=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/locations?api-version=2022-12-01" "value[].name")
watchers=$(az_tsv network watcher list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

declare -A have=()
while IFS="$US" read -r nw_id nw_name nw_loc; do
  [[ -z "${nw_id:-}" ]] && continue
  have["$nw_loc"]=1
done < <(tsv_safe <<<"$watchers")

missing=()
while IFS= read -r loc; do
  [[ -z "$loc" ]] && continue
  [[ -n "${have[$loc]:-}" ]] || missing+=("$loc")
done < <(sort -u <<<"$locations")

if (( ${#missing[@]} > 0 )); then
  list=$(printf '%s, ' "${missing[@]}")
  emit FAIL "/subscriptions/${SUBSCRIPTION_ID}" "$SUBSCRIPTION_ID" "global" \
    "Network Watcher is not enabled for the following locations in the subscription: ${list%, }."
else
  while IFS="$US" read -r nw_id nw_name nw_loc; do
    [[ -z "${nw_id:-}" ]] && continue
    emit PASS "$nw_id" "$nw_name" "$nw_loc" \
      "Network Watcher ${nw_name} is enabled in location ${nw_loc} in the subscription."
  done < <(tsv_safe <<<"$watchers")
fi
