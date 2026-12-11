#!/usr/bin/env bash
# defender_ensure_system_updates_are_applied
# Evaluated only when the three Defender for Cloud assessments below all exist
# (same as Prowler); FAIL if any of them is 'Unhealthy'. Like Prowler (which
# keys assessments by display name, the last one listed wins), the last
# matching assessment returned by the API is used for each display name.
# The finding is reported on the "System updates should be installed on your
# machines" assessment.
source "${AZCC_LIB:?}/common.sh"

LA="Log Analytics agent should be installed on virtual machines"
PC="Machines should be configured to periodically check for missing system updates"
SU="System updates should be installed on your machines"

rows=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Security/assessments?api-version=2020-01-01" \
  "value[?contains(['${LA}', '${PC}', '${SU}'], properties.displayName)].[properties.displayName, id, name, properties.status.code || '']")

declare -A found=() status=() ids=() names=()
while IFS="$US" read -r dname aid aname astatus; do
  [[ -z "${dname:-}" ]] && continue
  found[$dname]=1
  status[$dname]="${astatus:-}"
  ids[$dname]="$aid"
  names[$dname]="$aname"
done < <(tsv_safe <<<"$rows")

[[ -n "${found[$LA]:-}" && -n "${found[$PC]:-}" && -n "${found[$SU]:-}" ]] || exit 0

if [[ "${status[$LA]}" == "Unhealthy" || "${status[$PC]}" == "Unhealthy" || "${status[$SU]}" == "Unhealthy" ]]; then
  emit FAIL "${ids[$SU]}" "${names[$SU]}" "global" "System updates are not applied for all the VMs in the subscription."
else
  emit PASS "${ids[$SU]}" "${names[$SU]}" "global" "System updates are applied for all the VMs in the subscription."
fi
