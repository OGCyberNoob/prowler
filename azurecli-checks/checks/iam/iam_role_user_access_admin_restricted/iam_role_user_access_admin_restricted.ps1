# iam_role_user_access_admin_restricted
# One finding per role assignment at or above the subscription scope
# (atScope(), same as Prowler): FAIL when it grants the built-in User Access
# Administrator role (18d7d88d-d35e-4fb5-a5c3-7773c20a72d9).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$UAA = '/18d7d88d-d35e-4fb5-a5c3-7773c20a72d9'
$q = @'
value[].[
    (ends_with(properties.roleDefinitionId, '{{UAA}}') && 'FAIL') || 'PASS',
    id, name, 'global',
    (ends_with(properties.roleDefinitionId, '{{UAA}}')
      && join('', ['Role assignment ', name, ' grants User Access Administrator role to ', properties.principalType || '', ' ', properties.principalId || '', '.']))
      || join('', ['Role assignment ', name, ' does not grant User Access Administrator role.'])
  ]
'@.Replace('{{UAA}}', $UAA)
Arm-Rows ('/subscriptions/' + $SUBSCRIPTION_ID + '/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=atScope()') $q |
    Emit-Rows
