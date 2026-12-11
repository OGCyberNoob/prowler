#!/usr/bin/env bash
# defender_auto_provisioning_vulnerabilty_assessments_machines_on
# Based on the Defender for Cloud assessment "Machines should have a vulnerability assessment solution".
# Like Prowler (which keys assessments by display name, the last one listed
# wins), the status of the last matching assessment returned by the API is used.
# PASS unless that status is 'Unhealthy'. No finding when the assessment is absent.
source "${AZCC_LIB:?}/common.sh"

last=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Security/assessments?api-version=2020-01-01" \
  "value[?properties.displayName=='Machines should have a vulnerability assessment solution'].[id, name, properties.status.code || '']" | tail -n 1)
[[ -z "$last" ]] && exit 0

IFS="$US" read -r aid aname astatus < <(tsv_safe <<<"$last")
[[ "${astatus:-}" == "None" ]] && astatus=""
if [[ "$astatus" == "Unhealthy" ]]; then
  emit FAIL "$aid" "$aname" "global" "Vulnerability assessment is not set up in all VMs."
else
  emit PASS "$aid" "$aname" "global" "Vulnerability assessment is set up in all VMs."
fi
