# azcli-checks

Azure security checks that run with nothing but the **Azure CLI** and either **bash** or **PowerShell 7**.
A small Python orchestrator (standard library only) handles selection, scope and reports.

- **209 checks** across 22 services (Defender, Entra ID, Storage, Key Vault, SQL, Network, VM, AKS, App Service, ...).
- Every check has a **bash** (`.sh`) and a **PowerShell** (`.ps1`) version that you can read and edit.
- **Compliance frameworks** as JSON, including **FedRAMP 20x KSI** and **FedRAMP 20x FRR Class C**.
- **Scope**: subscriptions, resource groups, and **Azure Commercial or Azure Government**.
- **Reports**: HTML dashboard, **OSCAL 1.1.2 Assessment Results**, JSON, CSV, JUnit and per-framework compliance CSV/JSON.
- **Read-only**: checks only read configuration. Nothing is installed in the target environment, and no az extension is auto-installed.

---

## Requirements

| | Linux / macOS | Windows |
|---|---|---|
| Azure CLI | 2.50+ (`az`) | 2.50+ (MSI install) |
| Shell | bash 4+ (`--shell bash`, default) | PowerShell **7.3+** (`pwsh`, default) |
| Python | 3.8+ (stdlib only, no `pip install`) | 3.8+ |

PowerShell 7 also works on Linux and macOS with `--shell pwsh`. Windows PowerShell 5.1 is **not** supported.

### Permissions

| Scope | Role / permission | Used by |
|---|---|---|
| Each subscription | **Reader** | almost every check |
| Each subscription | **Security Reader** (or Reader) | Defender checks |
| Key Vaults | **Key Vault Reader** (RBAC vaults) or *list* access policy on keys/secrets | key/secret expiration and rotation checks |
| Microsoft Graph (application permissions for a service principal) | `Policy.Read.All`, `Directory.Read.All`, `RoleManagement.Read.Directory`, `User.Read.All`, `Application.Read.All`, `AuditLog.Read.All` | Entra ID (tenant) checks |

`AuditLog.Read.All` (MFA registration, sign-in activity) needs Entra ID P1/P2.
When a permission is missing, the affected check reports **MANUAL** (or **ERROR**) and the run continues.
A personal `az login` usually can't read every Graph endpoint. Use a service principal in pipelines, or `--skip-tenant-checks`.

---

## Quick start

```bash
az login                                   # or: az login --service-principal ...
cd azurecli-checks
./azcli-checks --compliance fedramp_20x_ksi_2026
```

```powershell
# Windows (PowerShell 7)
az login
cd azurecli-checks
.\azcli-checks.cmd --compliance fedramp_20x_ksi_2026      # or: python azcli-checks --compliance ...
```

The reports are written to `./output/`. Open `output/azcli-checks-<timestamp>.html` in a browser.

---

## Usage

### Pick what to run

```bash
./azcli-checks                                              # every check
./azcli-checks -c storage_secure_transfer_required_is_enabled keyvault_rbac_enabled
./azcli-checks -s storage keyvault                          # whole services
./azcli-checks --severity critical high
./azcli-checks --categories encryption
./azcli-checks --compliance fedramp_20x_ksi_2026 fedramp_20x_frr_class_c_2026
./azcli-checks --compliance ./my_framework.json             # your own framework file
./azcli-checks -C checks.json                               # ["check_a", "check_b"] or {"checks": [...]}
./azcli-checks -s defender -e defender_ensure_mcas_is_enabled   # exclude checks
./azcli-checks --excluded-services entra
```

Comma-separated values also work: `-c a,b,c`.

### Pick where to run

```bash
# Azure Government: point az at the cloud first; the tool refuses to run on a mismatch
az cloud set --name AzureUSGovernment && az login
./azcli-checks --azure-cloud gov --compliance fedramp_20x_ksi_2026

./azcli-checks --subscription-ids 00000000-0000-0000-0000-000000000000 11111111-...
./azcli-checks --subscription-names "Prod" "Shared Services"
./azcli-checks --tenant-id <tenant-guid>                    # all enabled subscriptions of that tenant
./azcli-checks --resource-groups rg-app rg-data             # only resources in these RGs
./azcli-checks --resource-groups rg-app --only-resource-group-findings   # drop subscription/tenant-level findings
./azcli-checks --skip-tenant-checks                         # no Entra ID / Graph checks
```

`--azure-cloud` accepts `AzureCloud` / `commercial` (default) and `AzureUSGovernment` / `gov`.
All ARM and Graph endpoints come from the active cloud, so the same checks run in both.

### Pick the shell

```bash
./azcli-checks --shell bash      # run the .sh scripts
./azcli-checks --shell pwsh      # run the .ps1 scripts (PowerShell 7.3+)
./azcli-checks --shell auto      # default: pwsh on Windows, bash elsewhere
AZCC_SHELL=pwsh ./azcli-checks   # same, via environment
```

`AZCC_BASH` / `AZCC_PWSH` override the path of the shell executable.

### Discover

```bash
./azcli-checks --list-services
./azcli-checks --list-checks -s storage
./azcli-checks --list-compliance
./azcli-checks --list-compliance-requirements fedramp_20x_ksi_2026
./azcli-checks --list-categories
```

### Reports and console

```bash
./azcli-checks -M html oscal                 # formats: json csv html oscal junit (default: json csv html oscal)
./azcli-checks -o reports -F nightly         # reports/nightly.html, reports/nightly.oscal-ar.json, ...
./azcli-checks --status FAIL                 # only FAIL findings in console and reports
./azcli-checks -q                            # console: only FAIL / ERROR
./azcli-checks --no-color --no-banner
```

| File | Content |
|---|---|
| `<name>.html` | Self-contained dashboard with four tabs: Dashboard, Checks run, Compliance, Findings |
| `<name>.oscal-ar.json` | OSCAL 1.1.2 Assessment Results: inventory, observations, findings per check and requirement, NIST controls |
| `<name>.json` / `<name>.csv` | One record per finding (`;`-delimited CSV) |
| `<name>.junit.xml` | JUnit, one test case per finding (for pipeline test tabs) |
| `<name>_<framework>.csv` / `.json` | Requirement-level compliance status per framework |

### Statuses and exit codes

| Status | Meaning |
|---|---|
| PASS / FAIL | evaluated by the check |
| MANUAL | can't be decided automatically, or a permission is missing (the message explains which) |
| ERROR | the check script failed (az error, timeout). The message has the reason |
| NOT_APPLICABLE | (compliance only) a requirement whose checks found no resources |

| Exit code | When |
|---|---|
| 0 | no FAIL findings, or `-z` / `--ignore-exit-code-3` |
| 3 | at least one FAIL finding |
| 2 | `--fail-on-error` and at least one check ERRORed |
| 1 | usage or Azure CLI error |

### Tuning

```bash
./azcli-checks -w 16 --timeout 1200          # parallel scripts (default 8), per-check timeout (default 900s)
./azcli-checks --config-file my-config.json  # thresholds, e.g. desired VM SKUs, retention days
./azcli-checks --mutelist-file mutelist.json # accepted risks are marked muted, not counted as FAIL
AZCC_RETRIES=5 ./azcli-checks                # retries of throttled / 5xx az calls (default 3)
```

The thresholds are in `config/config.json`. Copy it and change the values, for example `desired_vm_sku_sizes`, `recommended_minimal_tls_versions` or `vm_backup_min_daily_retention_days`.

Mutelist format (`Checks`, `Subscriptions` and `ResourceGroups` are wildcards; `Resources` are regexes matched on the resource id or name):

```json
{
  "Mutelist": [
    {
      "Checks": ["storage_*"],
      "Subscriptions": ["*"],
      "ResourceGroups": ["rg-legacy"],
      "Resources": ["^/subscriptions/.*/storageAccounts/legacylogs$"],
      "Reason": "Accepted risk RISK-123, expires 2027-06-30"
    }
  ]
}
```

---

## Compliance frameworks

Frameworks are JSON files in `compliance/`. Each requirement lists the Azure checks that evidence it.
A requirement with no checks is reported as MANUAL.

```json
{
  "framework": "MY-BASELINE",
  "name": "My Azure Baseline",
  "version": "1.0",
  "description": "Internal baseline",
  "requirements": [
    {
      "id": "BL-01",
      "name": "Encrypt data at rest",
      "description": "Storage and databases use encryption at rest.",
      "attributes": { "NISTControls": "SC-28, SC-28.1" },
      "checks": { "azure": ["storage_infrastructure_encryption_is_enabled", "sqlserver_tde_encryption_enabled"] }
    },
    {
      "id": "BL-02",
      "name": "Security awareness training",
      "description": "Reviewed annually.",
      "checks": { "azure": [] }
    }
  ]
}
```

Run it with `--compliance ./my_baseline.json`, or drop it into `compliance/` and use its file name as the key.
The OSCAL output reads the `NISTControls` attribute for `reviewed-controls`.
The legacy Prowler layout (`Framework`, `Requirements[].Checks`) is accepted too.

---

## Pipelines

The tool returns **exit code 3** when there are FAIL findings. Either let that fail the stage, or pass `-z` and gate on the reports.
Publish the `output/` folder as an artifact either way.

### Azure DevOps: Linux agent (bash)

```yaml
trigger: none
schedules:
  - cron: "0 6 * * 1"
    displayName: Weekly compliance scan
    branches: { include: [master] }
    always: true

pool:
  vmImage: ubuntu-latest

steps:
  - task: AzureCLI@2
    displayName: azcli-checks (FedRAMP 20x KSI)
    inputs:
      azureSubscription: my-service-connection      # service principal with Reader + Graph permissions
      scriptType: bash
      scriptLocation: inlineScript
      workingDirectory: azurecli-checks
      inlineScript: |
        ./azcli-checks --shell bash \
          --compliance fedramp_20x_ksi_2026 \
          -M html oscal junit json csv \
          -o "$(Build.ArtifactStagingDirectory)/azcli-checks" -F scan \
          --no-color -z

  - task: PublishTestResults@2
    condition: always()
    inputs:
      testResultsFormat: JUnit
      testResultsFiles: $(Build.ArtifactStagingDirectory)/azcli-checks/scan.junit.xml
      testRunTitle: azcli-checks

  - task: PublishPipelineArtifact@1
    condition: always()
    inputs:
      targetPath: $(Build.ArtifactStagingDirectory)/azcli-checks
      artifact: azcli-checks-report
```

### Azure DevOps: Windows agent (PowerShell)

```yaml
pool:
  vmImage: windows-latest

steps:
  - task: AzureCLI@2
    displayName: azcli-checks (PowerShell)
    inputs:
      azureSubscription: my-service-connection
      scriptType: pscore                             # PowerShell 7
      scriptLocation: inlineScript
      workingDirectory: azurecli-checks
      inlineScript: |
        python azcli-checks --shell pwsh `
          --compliance fedramp_20x_ksi_2026 `
          -o "$(Build.ArtifactStagingDirectory)\azcli-checks" -F scan `
          --no-color -z
        exit $LASTEXITCODE

  - task: PublishPipelineArtifact@1
    condition: always()
    inputs:
      targetPath: $(Build.ArtifactStagingDirectory)/azcli-checks
      artifact: azcli-checks-report
```

### Azure DevOps: Azure Government

Use a service connection created for the **AzureUSGovernment** environment. `AzureCLI@2` then sets the az cloud for you:

```yaml
      inlineScript: |
        az cloud show --query name -o tsv            # AzureUSGovernment
        ./azcli-checks --azure-cloud gov --compliance fedramp_20x_ksi_2026 fedramp_20x_frr_class_c_2026 -z
```

### GitHub Actions (OIDC)

```yaml
name: azcli-checks
on:
  workflow_dispatch:
  schedule:
    - cron: "0 6 * * 1"

permissions:
  id-token: write
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest            # or windows-latest with --shell pwsh
    steps:
      - uses: actions/checkout@v4

      - uses: azure/login@v2
        with:
          client-id: ${{ secrets.AZURE_CLIENT_ID }}
          tenant-id: ${{ secrets.AZURE_TENANT_ID }}
          allow-no-subscriptions: false
          # environment: AzureUSGovernment   # for Azure Government

      - name: Run azcli-checks
        working-directory: azurecli-checks
        run: |
          ./azcli-checks --compliance fedramp_20x_ksi_2026 \
            -o "$RUNNER_TEMP/azcli-checks" -F scan --no-color -z

      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: azcli-checks-report
          path: ${{ runner.temp }}/azcli-checks
```

### Gate on results

To fail the job only on high-impact failures, run a gated pass without `-z`:

```bash
./azcli-checks --severity critical high --status FAIL -M json -o gate --no-banner -q   # exit 3 on any failure
```

To also fail when a check couldn't run, for example because of a missing permission, add `--fail-on-error` (exit 2).

---

## Adding or editing checks

```
checks/<service>/<check_id>/
  <check_id>.sh              bash version      (helpers: lib/common.sh)
  <check_id>.ps1             PowerShell version (helpers: lib/common.ps1)
  <check_id>.metadata.json   title, severity, risk, remediation, categories
```

```bash
./azcli-checks --new-check storage storage_my_new_check               # subscription scope
./azcli-checks --new-check entra entra_my_tenant_check --tenant-scope  # tenant (Graph) scope, runs once
```

This scaffolds all three files. A new service is just a new folder under `checks/`, and it shows up in `--list-services` automatically.

A check reports findings only through `emit` / `emit_rows` (bash) or `Emit` / `Emit-Rows` (PowerShell). Each finding is a line of the form:

```
AZCC<TAB>PASS|FAIL|MANUAL<TAB>resource id<TAB>resource name<TAB>location<TAB>message
```

A non-zero exit (bash) or an uncaught error (PowerShell) turns the check into ERROR. Findings already emitted are kept.
Where possible, make the PASS/FAIL decision inside the az `--query` (JMESPath). Use `$ARM_URL` / `$GRAPH_URL` rather than hard-coded endpoints, so that checks work in Azure Government.

bash:

```bash
source "${AZCC_LIB:?}/common.sh"
az_tsv storage account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (enableHttpsTrafficOnly == \`true\` && 'PASS') || 'FAIL', id, name, location,
  join('', ['Storage account ', name, ' secure transfer: ', to_string(enableHttpsTrafficOnly)])
]" | emit_rows
```

PowerShell (use single-quoted here-strings for JMESPath, so `'` and `` ` `` need no escaping):

```powershell
. (Join-Path $env:AZCC_LIB 'common.ps1')
Az-Json storage account list --subscription $SUBSCRIPTION_ID --query @'
[].[(enableHttpsTrafficOnly == `true` && 'PASS') || 'FAIL', id, name, location,
    join('', ['Storage account ', name, ' secure transfer: ', to_string(enableHttpsTrafficOnly)])]
'@ | Emit-Rows
```

To debug one check by hand:

```bash
AZCC_LIB=$PWD/lib SUBSCRIPTION_ID=<sub> bash checks/storage/<id>/<id>.sh
AZCC_LIB=$PWD/lib SUBSCRIPTION_ID=<sub> pwsh -NoProfile -File lib/run.ps1 checks/storage/<id>/<id>.ps1
```

Keep the `.sh` and `.ps1` of a check in step, so that both shells give the same results.

---

## Layout

```
azurecli-checks/
  azcli-checks          entry point (python3 azcli-checks ...)
  azcli-checks.cmd      Windows launcher
  azcli_checks/         orchestrator: selection, runner, compliance, HTML, OSCAL
  lib/                  common.sh, common.ps1, run.ps1
  checks/               <service>/<check_id>/ scripts + metadata
  compliance/           framework JSON files
  config/config.json    check thresholds
```

## Notes

- The checks and metadata are adapted from the open-source Prowler Azure provider. Prowler itself is not needed or installed.
- Checks that need resources the subscription doesn't have simply produce no findings.
- `network_public_ip_shodan` needs a Shodan API key (`shodan_api_key` in the config, or the `AZCC_CFG_SHODAN_API_KEY` environment variable). Without one it produces no findings. With one, it sends the public IP addresses to api.shodan.io.
