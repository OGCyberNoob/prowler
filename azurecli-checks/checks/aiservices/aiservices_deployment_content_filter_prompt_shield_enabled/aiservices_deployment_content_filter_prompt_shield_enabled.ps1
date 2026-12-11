# aiservices_deployment_content_filter_prompt_shield_enabled
# For every model deployment of every AI services account: PASS when the
# deployment's content filter (RAI) policy has the `Jailbreak` filter enabled
# and blocking on prompts (Prompt Shields).
# MANUAL when the deployment uses the account default policy (empty
# raiPolicyName, which ARM does not identify), when the policy cannot be read
# or is not found, and (one per account) when the deployments cannot be read.
# Deployments whose enabled capabilities show only non-text models
# (embeddings, image generation) are skipped.
# Per account: 1 ARM call for deployments, +1 for RAI policies only when a
# deployment names a policy.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$API = 'api-version=2024-10-01'

$accounts = @(Az-Json cognitiveservices account list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location, kind: kind || ''}")

# Test-TakesTextPrompts CAPABILITIES: mirrors Prowler's _takes_text_prompts.
# CAPABILITIES is the deployment's properties.capabilities object (may be $null);
# a capability is enabled when its value is true or the string "true".
function Test-TakesTextPrompts($Capabilities) {
    $enabled = @()
    if ($null -ne $Capabilities) {
        foreach ($p in $Capabilities.PSObject.Properties) {
            if (Is-True $p.Value) { $enabled += $p.Name.ToLowerInvariant() }
        }
    }
    $text = @($enabled | Where-Object { $_ -in 'chatcompletion', 'completion', 'responses', 'assistants' }).Count -gt 0
    $nonText = @($enabled | Where-Object { $_ -in 'embeddings', 'imagegenerations' }).Count -gt 0
    $text -or -not $nonText
}

foreach ($a in $accounts) {
    if (-not $a.id) { continue }
    if (-not (Rg-Selected $a.id)) { continue }

    try {
        $deployments = @(Arm-Rows "$($a.id)/deployments?$API" @'
value[].{id: id, name: name, model: properties.model.name, policy: properties.raiPolicyName, caps: properties.capabilities}
'@)
    } catch {
        Emit MANUAL $a.id $a.name $a.location "Deployments of AI services account $($a.name) (kind $($a.kind)) could not be read."
        continue
    }
    if ($deployments.Count -eq 0) { continue }

    # RAI policies: name -> list of "name:source" (lower case) of enabled, blocking filters.
    $policies = @()
    $policiesOk = $true
    $policiesLoaded = $false
    foreach ($d in $deployments) {
        if (-not $d.id) { continue }
        if (-not (Test-TakesTextPrompts $d.caps)) { continue }
        $model = "$($d.model)"
        $policy = "$($d.policy)"
        $prefix = "AI services deployment $($d.name) (model $model) in account $($a.name)"

        if (-not $policy) {
            Emit MANUAL $d.id $d.name $a.location "$prefix uses the account default content filter policy, which Azure does not identify. Confirm that it blocks jailbreak attempts with Prompt Shields."
            continue
        }

        if (-not $policiesLoaded) {
            $policiesLoaded = $true
            try {
                $policies = @(Arm-Rows "$($a.id)/raiPolicies?$API" @'
value[].{name: name, filters: (properties.contentFilters || `[]`)[?enabled == `true` && blocking == `true`].join(':', [name || '', source || ''])}
'@)
            } catch {
                $policiesOk = $false
            }
        }

        if (-not $policiesOk) {
            Emit MANUAL $d.id $d.name $a.location "$prefix uses content filter policy $policy, which could not be read."
            continue
        }

        # -eq compares case-insensitively (the .sh lower-cases both sides).
        $found = @($policies | Where-Object { "$($_.name)" -eq $policy } | Select-Object -First 1)
        if ($found.Count -eq 0) {
            Emit MANUAL $d.id $d.name $a.location "$prefix uses content filter policy $policy, which was not found on the account."
        } elseif (@($found[0].filters) -contains 'jailbreak:prompt') {
            Emit PASS $d.id $d.name $a.location "$prefix uses content filter policy $policy, which blocks jailbreak attempts with Prompt Shields."
        } else {
            Emit FAIL $d.id $d.name $a.location "$prefix uses content filter policy $policy, which does not block jailbreak attempts with Prompt Shields."
        }
    }
}
