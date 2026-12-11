# defender_auto_provisioning_vulnerabilty_assessments_machines_on
# Based on the Defender for Cloud assessment "Machines should have a vulnerability assessment solution".
# Like Prowler (which keys assessments by display name, the last one listed
# wins), the status of the last matching assessment returned by the API is used.
# PASS unless that status is 'Unhealthy'. No finding when the assessment is absent.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
value[?properties.displayName=='Machines should have a vulnerability assessment solution'].{id: id, name: name, status: properties.status.code}
'@
$rows = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Security/assessments?api-version=2020-01-01" $q)
if ($rows.Count -eq 0) { return }

$last = $rows[-1]
if ($last.status -ceq 'Unhealthy') {
    Emit FAIL $last.id $last.name 'global' 'Vulnerability assessment is not set up in all VMs.'
} else {
    Emit PASS $last.id $last.name 'global' 'Vulnerability assessment is set up in all VMs.'
}
