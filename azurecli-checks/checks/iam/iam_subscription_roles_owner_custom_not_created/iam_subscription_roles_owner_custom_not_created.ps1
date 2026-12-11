# iam_subscription_roles_owner_custom_not_created
# Every custom role definition visible at the subscription scope: FAIL when it
# has an assignable scope (any scope starting with '/') and its permissions
# contain the '*' action (a custom "owner" role). Evaluated in JMESPath.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$bad = @'
(length(assignableScopes[?starts_with(@, '/')] || `[]`) > `0` && contains(permissions[].actions[] || `[]`, '*'))
'@
$q = @'
[].[
    ({{BAD}} && 'FAIL') || 'PASS',
    id, roleName, 'global',
    join('', ['Role ', roleName, ({{BAD}} && ' is a custom owner role.') || ' is not a custom owner role.'])
  ]
'@.Replace('{{BAD}}', $bad)
Az-Json role definition list --custom-role-only true --scope "/subscriptions/$SUBSCRIPTION_ID" `
    --subscription $SUBSCRIPTION_ID --query $q | Emit-Rows
