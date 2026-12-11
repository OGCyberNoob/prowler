# defender_container_images_resolved_vulnerabilities
# Based on the Defender for Cloud assessment "Azure running container images should have vulnerabilities resolved (powered by Microsoft Defender Vulnerability Management)".
# Like Prowler (which keys assessments by display name, the last one listed
# wins), the status of the last matching assessment returned by the API is used.
# PASS unless that status is 'Unhealthy'. No finding when the assessment is absent or NotApplicable.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
value[?properties.displayName=='Azure running container images should have vulnerabilities resolved (powered by Microsoft Defender Vulnerability Management)'].{id: id, name: name, status: properties.status.code}
'@
$rows = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Security/assessments?api-version=2020-01-01" $q)
if ($rows.Count -eq 0) { return }

$last = $rows[-1]
if ($last.status -ceq 'NotApplicable') { return }
if ($last.status -ceq 'Unhealthy') {
    Emit FAIL $last.id $last.name 'global' 'Azure running container images have unresolved vulnerabilities.'
} else {
    Emit PASS $last.id $last.name 'global' 'Azure running container images do not have unresolved vulnerabilities.'
}
