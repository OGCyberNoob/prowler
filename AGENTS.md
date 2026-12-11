# AGENTS.md: working on azcli-checks

This is for AI coding agents (and humans) who update, extend or run this repo.
Read this first. For user-facing usage and pipeline examples, see `azurecli-checks/README.md`.

## What this repo is

`azurecli-checks/` is a standalone Azure security scanner. It contains the Prowler Azure checks rewritten as
**Azure CLI scripts**, with one **bash** and one **PowerShell 7** version per check. A thin, **stdlib-only Python**
orchestrator selects checks, runs them per subscription or tenant, and writes reports: an HTML dashboard,
OSCAL 1.1.2 Assessment Results, JSON, CSV, JUnit and per-framework compliance files.

It exists because the client environment **does not allow Prowler** (or any extra installs) to be deployed.
Deployment means copying `azurecli-checks/` and running it next to `az`.

```
/                         repo root (default branch: master)
  AGENTS.md               this file
  dev/lint_ps1.py         structural lint for .ps1 checks (dev only, not deployed)
  azurecli-checks/        THE PRODUCT: everything deployed lives here
    azcli-checks          entry point (python3)
    azcli-checks.cmd      Windows launcher
    azcli_checks/         orchestrator package
      cli.py              argparse, selection, banner, outputs, exit codes
      checks.py           check discovery (Check: script .sh, ps_script .ps1, metadata)
      runner.py           resolve_shell(), Runner (thread pool), Finding, Mutelist, config_env()
      azure.py            az cloud / subscription discovery
      compliance.py       framework parsing + requirement status
      outputs.py          json / csv / junit / compliance files
      html_report.py      dashboard (self-contained HTML + vanilla JS)
      oscal.py            OSCAL 1.1.2 assessment-results
      scaffold.py         --new-check templates (.sh + .ps1 + metadata)
    lib/common.sh         bash helpers sourced by every .sh check
    lib/common.ps1        PowerShell helpers dot-sourced by every .ps1 check
    lib/run.ps1           launcher for .ps1 checks (uncaught error -> stderr "ERROR: ..." + exit 1)
    checks/<service>/<check_id>/{<check_id>.sh, <check_id>.ps1, <check_id>.metadata.json}
    compliance/*.json     frameworks (FedRAMP 20x KSI, FedRAMP 20x FRR Class C)
    config/config.json    check thresholds ({"azure": {...}})
```

## Hard rules

1. **No new dependencies.** The runtime is `az` + bash or pwsh + Python 3.8+ stdlib only. No `pip install`,
   no PowerShell modules (Az, Microsoft.Graph), no `jq`. No az extensions: `AZURE_EXTENSION_USE_DYNAMIC_INSTALL=no`
   is set on purpose, so a check that needs an extension must use `az rest` instead.
2. **Read-only.** Checks only issue GET/list calls. Never add a create, update or delete call, even "for testing".
   A few POST *list* actions (e.g. function keys) are the only exception.
3. **Keep the shells in parity.** Every check has a `.sh` **and** a `.ps1` that make the same PASS/FAIL/MANUAL
   decisions with the same resource id, name, location and message. When you change one, change the other.
4. **No hard-coded endpoints.** Use `$ARM_URL` / `$GRAPH_URL` (both shells), never `management.azure.com` /
   `graph.microsoft.com`, so the checks also work in **Azure Government** (`management.usgovcloudapi.net`,
   `graph.microsoft.us`).
5. **Nothing Prowler-specific at runtime.** Metadata was copied from Prowler, but nothing may import or call Prowler.
   Keep the `Recommendation.Url` links pointing to Microsoft docs, not hub.prowler.com.
6. **Do not add files to `azurecli-checks/` that are not needed to run it.** Dev tooling goes in `/dev`.
7. Don't commit secrets, output folders (`output/`) or `.claude/settings.local.json` (they're in `.gitignore`).

## The check contract (both shells)

The runner executes a check once per subscription, or once per tenant when the metadata has
`"AzCliScope": "tenant"` (Entra ID / Graph checks). It passes these environment variables:

| Variable | Meaning |
|---|---|
| `SUBSCRIPTION_ID`, `SUBSCRIPTION_NAME` | subscription being scanned (empty for tenant checks) |
| `TENANT_ID`, `CHECK_ID` | tenant id, check id |
| `AZCC_CLOUD` | `AzureCloud` / `AzureUSGovernment` (**not** `AZURE_CLOUD`: that name breaks the Azure SDK inside az) |
| `ARM_URL`, `GRAPH_URL` | endpoints of the active cloud, no trailing slash |
| `AZCC_RESOURCE_GROUPS` | comma-separated RG filter (empty = all). The runner also post-filters findings by resource id |
| `AZCC_CFG_<KEY>` | every key of `config/config.json` → `azure`, upper-cased; lists are comma-joined, bools `true`/`false` |
| `AZCC_LIB` | path of `lib/` |

Output: each finding is **one stdout line**:

```
AZCC<TAB>STATUS<TAB>RESOURCE_ID<TAB>RESOURCE_NAME<TAB>LOCATION<TAB>STATUS_EXTENDED
```

- STATUS is `PASS`, `FAIL` or `MANUAL`. Write these lines only through `emit`/`emit_rows` (bash) or `Emit`/`Emit-Rows` (PowerShell).
- All other stdout is ignored. Diagnostics go to stderr.
- **ERROR**: a non-zero exit in bash, or an uncaught exception in PowerShell. The runner adds an ERROR finding whose message comes from the last stderr line containing `ERROR`. Findings already emitted are kept.
- **MANUAL**: use it when the check cannot decide, for example because a permission or licence is missing. Say in the message what is missing.
- **No resources means no findings.** That is normal, and the compliance view shows such requirements as NOT_APPLICABLE.

Let az's `--query` (JMESPath) make the PASS/FAIL decision where it can. Use shell logic only where JMESPath can't,
for example dates, version compares, case-insensitive matching, or joins across calls.

## Bash checks (`.sh`): helpers and pitfalls

Start with `source "${AZCC_LIB:?}/common.sh"`. It sets `errexit nounset pipefail`, and defines an `az()` wrapper that
retries throttling and 5xx errors (`AZCC_RETRIES`, default 3).

Helpers:
- **Calling az:** `az_tsv`, `az_tsv_soft`, `rest_rows` / `arm_rows` / `graph_rows` (follow `nextLink` / `@odata.nextLink`), `rest_tsv`.
- **Emitting findings:** `emit`, `emit_rows`.
- **Config:** `cfg`, `cfg_contains`.
- **Dates, versions and booleans:** `days_since`, `days_until`, `version_ge`, `is_true`.
- **Resource groups:** `rg_from_id`, `rg_selected`, `for_each_rg`.

Pitfalls, all hit before:
- **tsv quirks:** null prints as `None`, and booleans print as `True`/`False`.
- **Single row:** a query that returns one row of scalars prints one value per line. Wrap it as `[[ ... ]]`.
- **Empty columns:** `IFS=$'\t'` collapses empty columns. Pipe tsv through `tsv_safe` and read with `IFS="$US"`
  (`while IFS="$US" read -r a b c; do ...; done < <(tsv_safe <<<"$rows")`). `emit_rows` already does this.
- **errexit gaps:** errexit is ignored inside `if`, `||` and `!`. Helpers that call az use an explicit `|| return 1`; keep that.
- **Backticks:** escape the backtick of JMESPath literals inside double quotes: `` \`true\` ``.
- **Leading zeros:** a number like `08` breaks `(( ))` arithmetic, because bash reads it as octal. Use `10#$n`.

## PowerShell checks (`.ps1`): helpers and pitfalls

Start with `. (Join-Path $env:AZCC_LIB 'common.ps1')`. You need PowerShell **7.3+**; Windows PowerShell 5.1 is not supported.
The runner starts checks as `pwsh -NoProfile -NonInteractive -File lib/run.ps1 <check.ps1>`.

Helpers:
- **Calling az (JSON output, parsed):**
  - `Az-Json` throws on failure.
  - `Az-JsonSoft` returns nothing on failure.
  - `Az-Try` returns `{Ok; Data; Error}`.
- **REST:** `Rest-Rows` / `Arm-Rows` / `Graph-Rows` follow the paging links and throw on failure. `Rest-Json` makes a single GET.
- **Emitting findings:** `Emit`, `Emit-Rows`.
- **Config:** `Cfg`, `Cfg-List`, `Cfg-Contains`.
- **Dates, versions and booleans:** `Days-Since`, `Days-Until`, `Version-Ge`, `Is-True`.
- **Resource groups:** `Rg-FromId`, `Rg-Selected`, `Get-SelectedRgs`.
- **Variables:** `$SUBSCRIPTION_ID`, `$TENANT_ID`, `$ARM_URL`, `$GRAPH_URL` and `$CHECK_ID` are set as PowerShell variables.

Pitfalls:
- **JSON types:** output is JSON, so null is `$null` and booleans are `$true`/`$false`. There are no tsv workarounds.
- **Single-item arrays:** always wrap stored results in `@()`, as in `$rows = @(Az-Json ...)`, because PowerShell unrolls one-element arrays.
- **JMESPath strings:** put queries in **single-quoted here-strings** `@'...'@`, with the closing `'@` at column 0. Inside one, `'` and
  `` ` `` need no escaping. Insert values with `.Replace('{{X}}', $x)`, never `-f`, because JMESPath braces break it.
  Never put a JMESPath backtick literal inside a `"..."` string, where `` ` `` is PowerShell's escape character.
- **Graph URLs:** keep `$select` / `$filter` / `$top` out of variable interpolation. Use single quotes, or `+` concatenation.
- **Exit codes:** `exit N` inside a check is **lost**, because `run.ps1` invokes it with `&`. To make a check ERROR, `throw`.
  To stop with no finding, `return`.
- **Case:** `-eq`, `-like`, `-in` and `-contains` are case-insensitive. Use `-ceq`, `-clike` and so on where the `.sh` compares case-sensitively.
- **Dates:** `ConvertFrom-Json` turns ISO date strings into `[datetime]`. `Days-*` and `Emit` handle that; don't string-slice dates.
- **Windows quoting:** on Windows, `common.ps1` calls the CLI's Python (`...\CLI2\python.exe -IBm azure.cli`) directly,
  because `az.cmd` mangles arguments containing `" & | < >`. Don't bypass the `az` / `Az-*` helpers with `& az.cmd`.
- **Strict mode:** `Set-StrictMode -Version 1` is on, so reading an undefined variable fails. Missing JSON properties are fine and return `$null`.
- **Output:** never emit findings with Write-Host or Write-Output; use `Emit`.

## Adding a check or a service

1. `cd azurecli-checks && ./azcli-checks --new-check <service> <service>_<what>` (add `--tenant-scope` for Graph checks).
   This creates the `.sh`, `.ps1` and `.metadata.json`. A new service is just a new folder, and nothing else needs registering.
2. Fill in the metadata: `CheckTitle`, `Severity` (critical, high, medium, low or informational), `Description`, `Risk`,
   `Remediation`, `Categories`, `ResourceType`. Keep `"AzCliScope": "tenant"` for tenant checks.
3. Write the `.sh` first, test it live, then port it to the `.ps1` with the same decisions and messages.
4. Map it in a framework if needed: `compliance/<fw>.json` → `requirements[].checks.azure[]`.
5. Run the verification below.

**Compliance framework format** (universal layout; the legacy Prowler `Requirements[].Checks` layout also parses):
`{"framework","name","version","description","requirements":[{"id","name","description","attributes":{"NISTControls":"AC-2, ..."},"checks":{"azure":[...]}}]}`.
The file name without `.json` is the `--compliance` key. `attributes.NISTControls` feeds OSCAL `reviewed-controls`.

**Config**: a new threshold goes in `config/config.json` under `azure`. Scripts read it as `cfg my_key default` or
`Cfg 'my_key' 'default'`, which reads the env var `AZCC_CFG_MY_KEY`.

## Verification before you commit

```bash
cd azurecli-checks
python3 -m py_compile azcli_checks/*.py
./azcli-checks --list-checks | tail -1                    # count; a "(bash only)"/"(pwsh only)" tag means a missing twin
python3 ../dev/lint_ps1.py checks/*/*/*.ps1               # must print "0 with problems"
bash -n checks/<service>/<id>/<id>.sh                     # syntax
# live, read-only (needs az login + Reader):
./azcli-checks -c <id> --shell bash -o /tmp/azcc-bash -F t -M json
./azcli-checks -c <id> --shell pwsh -o /tmp/azcc-pwsh -F t -M json
python3 - <<'EOF'
import json
k = lambda f: sorted((x["status"], x["resource_id"], x["status_extended"]) for x in json.load(open(f)))
a, b = k("/tmp/azcc-bash/t.json"), k("/tmp/azcc-pwsh/t.json")
print("shells agree" if a == b else "DIFF:\n" + "\n".join(map(str, set(a) ^ set(b))))
EOF
```

If you can't create the resource a check needs, test the logic with a **fake `az`**: put a script named `az` earlier on
`PATH` that prints canned JSON (for the `.ps1`) or tsv (for the `.sh`). Many services were only verified this way.
For the OSCAL output, validate against the NIST OSCAL v1.1.2 assessment-results JSON schema when you change `oscal.py`.

## Running

```bash
az login                                     # or service principal; Gov: az cloud set --name AzureUSGovernment first
cd azurecli-checks
./azcli-checks --compliance fedramp_20x_ksi_2026               # all enabled subscriptions
./azcli-checks --azure-cloud gov --subscription-ids <id> --resource-groups rg1 rg2 -s storage keyvault
./azcli-checks --shell pwsh ...                                # PowerShell versions (default on Windows)
```

| Exit code | Meaning |
|---|---|
| 0 | no FAIL |
| 3 | FAIL findings (unless `-z`) |
| 2 | ERROR with `--fail-on-error` |
| 1 | usage or az error |

Reports go to `output/` (`-o`, `-F`). See the README for all flags, the mutelist format and the pipeline YAML.

**Permissions:**
- **Reader** on each subscription.
- **Key Vault Reader** (or access policies) for the key and secret checks.
- **Graph application permissions** for the Entra checks: `Policy.Read.All`, `Directory.Read.All`,
  `RoleManagement.Read.Directory`, `User.Read.All`, `Application.Read.All`, and `AuditLog.Read.All` (needs Entra ID P1/P2).
- A user `az login` gets HTTP 403 on some Graph endpoints. Those checks then report MANUAL.

## Known caveats and intended differences from Prowler

- **PowerShell versions:** the `.ps1` checks have been linted and reviewed against the `.sh` versions, but **have not yet been executed**,
  because no pwsh was available when they were written. Before relying on them, run the shell-parity comparison above across all checks.
- **Untested against real resources:** many services were tested only against a fake `az`, because the dev subscription had no such resources.
- **`network_watcher_enabled`:** it mirrors Prowler's logic, which effectively always FAILs. The NSG port checks also mirror Prowler's narrow rule matching.
- **Function-app key checks:** three of them use POST list actions and only count keys.
- **Fixed Prowler bugs:** some known Prowler bugs were fixed here, so results can differ from Prowler on purpose. The script header comments
  say where. Some comments still mention Prowler as the reference behaviour; that is fine.
- **`network_public_ip_shodan`:** it runs only when `shodan_api_key` is configured, and then it calls api.shodan.io (external).

## Git

- The default branch is `master`. Keep commits focused, for example "add <check>" or "fix <check> parity".
- There is no CI in this repo. Run the verification steps yourself.
