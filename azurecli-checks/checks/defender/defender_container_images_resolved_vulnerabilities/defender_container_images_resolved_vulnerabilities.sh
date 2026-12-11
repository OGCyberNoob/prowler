#!/usr/bin/env bash
# defender_container_images_resolved_vulnerabilities
# Based on the Defender for Cloud assessment "Azure running container images should have vulnerabilities resolved (powered by Microsoft Defender Vulnerability Management)".
# Like Prowler (which keys assessments by display name, the last one listed
# wins), the status of the last matching assessment returned by the API is used.
# PASS unless that status is 'Unhealthy'. No finding when the assessment is absent or NotApplicable.
source "${AZCC_LIB:?}/common.sh"

last=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Security/assessments?api-version=2020-01-01" \
  "value[?properties.displayName=='Azure running container images should have vulnerabilities resolved (powered by Microsoft Defender Vulnerability Management)'].[id, name, properties.status.code || '']" | tail -n 1)
[[ -z "$last" ]] && exit 0

IFS="$US" read -r aid aname astatus < <(tsv_safe <<<"$last")
[[ "${astatus:-}" == "None" ]] && astatus=""
[[ "$astatus" == "NotApplicable" ]] && exit 0
if [[ "$astatus" == "Unhealthy" ]]; then
  emit FAIL "$aid" "$aname" "global" "Azure running container images have unresolved vulnerabilities."
else
  emit PASS "$aid" "$aname" "global" "Azure running container images do not have unresolved vulnerabilities."
fi
