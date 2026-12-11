# defender_ensure_system_updates_are_applied
# Evaluated only when the three Defender for Cloud assessments below all exist
# (same as Prowler); FAIL if any of them is 'Unhealthy'. Like Prowler (which
# keys assessments by display name, the last one listed wins), the last
# matching assessment returned by the API is used for each display name.
# The finding is reported on the "System updates should be installed on your
# machines" assessment.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$LA = 'Log Analytics agent should be installed on virtual machines'
$PC = 'Machines should be configured to periodically check for missing system updates'
$SU = 'System updates should be installed on your machines'

$q = @'
value[?contains(['{{LA}}', '{{PC}}', '{{SU}}'], properties.displayName)].{dname: properties.displayName, id: id, name: name, status: properties.status.code}
'@.Replace('{{LA}}', $LA).Replace('{{PC}}', $PC).Replace('{{SU}}', $SU)
$rows = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Security/assessments?api-version=2020-01-01" $q)

# last one listed wins (display names are matched exactly by the query)
$found = @{}
foreach ($r in $rows) {
    if ("$($r.dname)" -eq '') { continue }
    $found["$($r.dname)"] = $r
}

if (-not ($found.ContainsKey($LA) -and $found.ContainsKey($PC) -and $found.ContainsKey($SU))) { return }

$su = $found[$SU]
if ($found[$LA].status -ceq 'Unhealthy' -or $found[$PC].status -ceq 'Unhealthy' -or $su.status -ceq 'Unhealthy') {
    Emit FAIL $su.id $su.name 'global' 'System updates are not applied for all the VMs in the subscription.'
} else {
    Emit PASS $su.id $su.name 'global' 'System updates are applied for all the VMs in the subscription.'
}
