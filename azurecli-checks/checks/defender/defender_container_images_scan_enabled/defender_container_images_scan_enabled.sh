#!/usr/bin/env bash
# defender_container_images_scan_enabled
# PASS when the Containers Defender plan has the
# ContainerRegistriesVulnerabilityAssessments extension enabled. No finding when
# the Containers plan is not returned (same as Prowler).
# Note: the API returns isEnabled as the string "True"/"False"; it is compared
# explicitly here (Prowler treats any present extension as enabled).
source "${AZCC_LIB:?}/common.sh"

az_tsv security pricing list --subscription "$SUBSCRIPTION_ID" --query "value[?name=='Containers'].[
  (length((extensions || \`[]\`)[?name=='ContainerRegistriesVulnerabilityAssessments' && (isEnabled == 'True' || isEnabled == \`true\`)]) > \`0\` && 'PASS') || 'FAIL',
  id, name, 'global',
  join('', ['Container image scan is ',
            (length((extensions || \`[]\`)[?name=='ContainerRegistriesVulnerabilityAssessments' && (isEnabled == 'True' || isEnabled == \`true\`)]) > \`0\` && 'enabled.') || 'disabled.'])
]" | emit_rows
