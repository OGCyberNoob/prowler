# iam_custom_role_has_permissions_to_administer_resource_locks
# Same walk as Prowler: custom roles are reported in API order with FAIL until
# the first role whose actions match ^Microsoft.Authorization/locks/.* (PASS),
# then the evaluation stops. No custom roles -> no finding.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$roles = @(Az-Json role definition list --custom-role-only true --scope "/subscriptions/$SUBSCRIPTION_ID" `
    --subscription $SUBSCRIPTION_ID --query '[].{id: id, name: roleName, actions: permissions[].actions[] || `[]`}')

foreach ($r in $roles) {
    if (-not $r.id) { continue }
    $found = $false
    foreach ($a in @($r.actions)) {
        # Python re.search('^Microsoft.Authorization/locks/.*'): '.' is any char.
        if ("$a" -cmatch '^Microsoft.Authorization/locks/') { $found = $true; break }
    }
    if ($found) {
        Emit PASS $r.id $r.name global "Role $($r.name) has permission to administer resource locks."
        break
    }
    Emit FAIL $r.id $r.name global "Role $($r.name) has no permission to administer resource locks."
}
