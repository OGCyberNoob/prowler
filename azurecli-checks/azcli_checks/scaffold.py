"""Scaffold a new check: checks/<service>/<check_id>/{<check_id>.sh,<check_id>.ps1,<check_id>.metadata.json}."""

import json
import os
import re
import stat

from azcli_checks import CHECKS_DIR

SCRIPT_TEMPLATE = """#!/usr/bin/env bash
# {check_id}
# TODO: describe what PASSes and what FAILs.
# Contract: see the header of lib/common.sh. Let az's --query decide PASS/FAIL where possible.
source "${{AZCC_LIB:?}}/common.sh"

# Example - replace with the resource and property you want to evaluate:
az_tsv resource list --subscription "$SUBSCRIPTION_ID" --query "[?type=='Microsoft.Example/things'].[
  (properties.someSetting == \\`true\\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Resource ', name, ' has someSetting ',
            (properties.someSetting == \\`true\\` && 'enabled') || 'disabled', '.'])
]" | emit_rows
"""

TENANT_SCRIPT_TEMPLATE = """#!/usr/bin/env bash
# {check_id}  (tenant scope, Microsoft Graph)
# Required Graph application permissions: TODO (e.g. Policy.Read.All)
# Contract: see the header of lib/common.sh.
source "${{AZCC_LIB:?}}/common.sh"

graph_rows "/v1.0/TODO?\\$select=id,displayName" "value[].[
  'MANUAL', id, displayName, 'global', join('', ['TODO evaluate ', displayName])
]" | emit_rows
"""

PS_SCRIPT_TEMPLATE = """# {check_id}
# TODO: describe what PASSes and what FAILs.
# Contract: see the header of lib/common.ps1. Keep it in step with {check_id}.sh.
. (Join-Path $env:AZCC_LIB 'common.ps1')

# Example - replace with the resource and property you want to evaluate:
Az-Json resource list --subscription $SUBSCRIPTION_ID --query @'
[?type=='Microsoft.Example/things'].[
  (properties.someSetting == `true` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Resource ', name, ' has someSetting ',
            (properties.someSetting == `true` && 'enabled') || 'disabled', '.'])
]
'@ | Emit-Rows
"""

PS_TENANT_SCRIPT_TEMPLATE = """# {check_id}  (tenant scope, Microsoft Graph)
# Required Graph application permissions: TODO (e.g. Policy.Read.All)
# Contract: see the header of lib/common.ps1. Keep it in step with {check_id}.sh.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Graph-Rows '/v1.0/TODO?$select=id,displayName' @'
value[].['MANUAL', id, displayName, 'global', join('', ['TODO evaluate ', displayName])]
'@ | Emit-Rows
"""


def new_check(service: str, check_id: str, tenant: bool = False, checks_dir: str = CHECKS_DIR):
    for value, label in ((service, "service"), (check_id, "check id")):
        if not re.fullmatch(r"[a-z0-9][a-z0-9_]*", value):
            raise ValueError(f"{label} '{value}' must be lowercase snake_case")
    if not check_id.startswith(service + "_"):
        raise ValueError(f"check id should start with the service name: '{service}_...'")
    folder = os.path.join(checks_dir, service, check_id)
    if os.path.exists(folder):
        raise FileExistsError(f"{folder} already exists")
    os.makedirs(folder)

    script = os.path.join(folder, f"{check_id}.sh")
    with open(script, "w", encoding="utf-8") as fh:
        fh.write((TENANT_SCRIPT_TEMPLATE if tenant else SCRIPT_TEMPLATE).format(check_id=check_id))
    os.chmod(script, os.stat(script).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    ps_script = os.path.join(folder, f"{check_id}.ps1")
    with open(ps_script, "w", encoding="utf-8", newline="\n") as fh:
        fh.write((PS_TENANT_SCRIPT_TEMPLATE if tenant else PS_SCRIPT_TEMPLATE).format(check_id=check_id))

    metadata = {
        "Provider": "azure",
        "CheckID": check_id,
        "CheckTitle": "TODO",
        "CheckType": [],
        "ServiceName": service,
        "SubServiceName": "",
        "ResourceIdTemplate": "",
        "Severity": "medium",
        "ResourceType": "",
        "ResourceGroup": "",
        "Description": "TODO",
        "Risk": "TODO",
        "RelatedUrl": "",
        "AdditionalURLs": [],
        "Remediation": {
            "Code": {"CLI": "", "NativeIaC": "", "Other": "", "Terraform": ""},
            "Recommendation": {"Text": "TODO", "Url": ""},
        },
        "Categories": [],
        "DependsOn": [],
        "RelatedTo": [],
        "Notes": "",
    }
    if tenant:
        metadata["AzCliScope"] = "tenant"
    meta = os.path.join(folder, f"{check_id}.metadata.json")
    with open(meta, "w", encoding="utf-8") as fh:
        json.dump(metadata, fh, indent=2)
        fh.write("\n")
    return [script, ps_script, meta]
