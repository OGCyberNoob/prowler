"""Command line interface."""

import argparse
import json
import os
import sys
import time
from collections import Counter, defaultdict

from azcli_checks import DEFAULT_CONFIG, __version__
from azcli_checks.azure import AzureCliError, get_cloud, get_subscriptions
from azcli_checks.checks import SEVERITIES, load_checks, select_checks
from azcli_checks.compliance import load_frameworks, resolve_framework
from azcli_checks.outputs import (
    compliance_summary,
    write_compliance,
    write_csv,
    write_json,
    write_junit,
)
from azcli_checks.html_report import build_report_data, write_dashboard
from azcli_checks.oscal import write_oscal
from azcli_checks.runner import Mutelist, Runner, resolve_shell

OUTPUT_FORMATS = ["json", "csv", "html", "oscal", "junit"]

COLORS = {"PASS": "\033[32m", "FAIL": "\033[31m", "MANUAL": "\033[33m", "ERROR": "\033[35m", "MUTED": "\033[90m"}
RESET = "\033[0m"


def _split(values):
    """Accept both `-c a b` and `-c a,b`."""
    if not values:
        return values
    out = []
    for v in values:
        out.extend(x.strip() for x in v.split(",") if x.strip())
    return out


def build_parser():
    p = argparse.ArgumentParser(
        prog="azcli-checks",
        description="Azure security checks implemented with the Azure CLI (bash or PowerShell + az).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  azcli-checks                                     # every check, every enabled subscription
  azcli-checks -c storage_secure_transfer_required_is_enabled
  azcli-checks -s storage keyvault --severity critical high
  azcli-checks --compliance fedramp_20x_ksi_2026
  azcli-checks --compliance ./my_framework.json
  azcli-checks --subscription-ids <id1> <id2> --resource-groups rg-app rg-data
  azcli-checks --azure-cloud AzureUSGovernment --compliance fedramp_20x_ksi_2026
""",
    )
    p.add_argument("--version", action="version", version=f"azcli-checks {__version__}")

    lst = p.add_argument_group("listing")
    lst.add_argument("--list-checks", action="store_true", help="list checks (honours selection filters)")
    lst.add_argument("--list-services", action="store_true", help="list services")
    lst.add_argument("--list-compliance", action="store_true", help="list compliance frameworks")
    lst.add_argument("--list-compliance-requirements", metavar="FRAMEWORK", nargs="+",
                     help="list requirements and mapped checks of frameworks")
    lst.add_argument("--list-categories", action="store_true", help="list check categories")

    dev = p.add_argument_group("authoring")
    dev.add_argument("--new-check", nargs=2, metavar=("SERVICE", "CHECK_ID"),
                     help="scaffold checks/<SERVICE>/<CHECK_ID>/ with a script and metadata template "
                          "(creates the service folder if it is new)")
    dev.add_argument("--tenant-scope", action="store_true",
                     help="with --new-check: the check runs once per tenant (Entra ID / Graph)")

    sel = p.add_argument_group("check selection")
    sel.add_argument("-c", "--checks", nargs="+", help="check ids to run")
    sel.add_argument("-C", "--checks-file", help="JSON file with a list of check ids (or {'checks': [...]})")
    sel.add_argument("-s", "--services", nargs="+", help="services to run (e.g. storage keyvault)")
    sel.add_argument("--compliance", nargs="+", metavar="FRAMEWORK",
                     help="run the checks of these frameworks (key, framework id or path to a JSON file) "
                          "and write compliance reports")
    sel.add_argument("--severity", nargs="+", choices=SEVERITIES)
    sel.add_argument("--categories", nargs="+")
    sel.add_argument("-e", "--excluded-checks", nargs="+")
    sel.add_argument("--excluded-services", nargs="+")

    scope = p.add_argument_group("scope")
    scope.add_argument("--azure-cloud", metavar="CLOUD",
                       help="AzureCloud (commercial, default) or AzureUSGovernment (gov). "
                            "Must match `az cloud show`; the runner refuses to run otherwise.")
    scope.add_argument("--subscription-ids", nargs="+", help="subscription ids (default: all enabled in tenant)")
    scope.add_argument("--subscription-names", nargs="+", help="subscription names")
    scope.add_argument("--tenant-id", help="limit to subscriptions of this tenant (default: tenant of default subscription)")
    scope.add_argument("--resource-groups", nargs="+", help="only report resources in these resource groups")
    scope.add_argument("--only-resource-group-findings", action="store_true",
                       help="with --resource-groups, drop subscription/tenant-level findings "
                            "(Defender plans, Entra settings, ...) instead of keeping them")
    scope.add_argument("--skip-tenant-checks", action="store_true",
                       help="skip tenant-scoped checks (Entra ID / Microsoft Graph)")

    run = p.add_argument_group("execution")
    run.add_argument("--config-file", default=DEFAULT_CONFIG, help="JSON config with check thresholds")
    run.add_argument("--mutelist-file", help='JSON mutelist: {"Mutelist": [{"Checks": ["*"], "Subscriptions": ["*"], "ResourceGroups": ["*"], "Resources": ["<regex>"], "Reason": "..."}]}')
    run.add_argument("--shell", default=os.environ.get("AZCC_SHELL", "auto"),
                     choices=["auto", "bash", "pwsh", "powershell"],
                     help="run the bash (.sh) or PowerShell 7.3+ (.ps1) version of the checks; "
                          "auto = pwsh on Windows, bash elsewhere (default: auto, or $AZCC_SHELL)")
    run.add_argument("-w", "--workers", type=int, default=8, help="parallel check executions (default 8)")
    run.add_argument("--timeout", type=int, default=900, help="per-check timeout in seconds (default 900)")

    out = p.add_argument_group("output")
    out.add_argument("-M", "--output-formats", nargs="+", default=["json", "csv", "html", "oscal"],
                     help="html = dashboard report; oscal = OSCAL 1.1.2 Assessment Results JSON (default: json csv html oscal)",
                     choices=OUTPUT_FORMATS)
    out.add_argument("-o", "--output-directory", default="output")
    out.add_argument("-F", "--output-filename", help="base file name (default azcli-checks-<timestamp>)")
    out.add_argument("--status", nargs="+", choices=["PASS", "FAIL", "MANUAL", "ERROR"],
                     help="only show/report findings with these statuses")
    out.add_argument("-q", "--quiet", action="store_true", help="console: only print FAIL/ERROR findings")
    out.add_argument("--no-color", action="store_true")
    out.add_argument("--no-banner", action="store_true")

    ec = p.add_argument_group("exit code")
    ec.add_argument("-z", "--ignore-exit-code-3", action="store_true",
                    help="exit 0 even when there are failed findings")
    ec.add_argument("--fail-on-error", action="store_true",
                    help="exit 2 when any check could not run (ERROR)")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except AttributeError:
        pass
    for name in ("checks", "services", "compliance", "excluded_checks", "excluded_services",
                 "subscription_ids", "subscription_names", "resource_groups", "categories",
                 "list_compliance_requirements"):
        setattr(args, name, _split(getattr(args, name)))
    color = sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")

    def c(status, text=None):
        text = status if text is None else text
        return f"{COLORS.get(status, '')}{text}{RESET}" if color else text

    if args.new_check:
        from azcli_checks.scaffold import new_check

        try:
            created = new_check(*args.new_check, tenant=args.tenant_scope)
        except (ValueError, FileExistsError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        print("Created:\n  " + "\n  ".join(created))
        return 0

    all_checks = load_checks()
    frameworks = load_frameworks()

    # ---- listing ---------------------------------------------------------
    if args.list_services:
        counts = Counter(ch.service for ch in all_checks.values())
        for s, n in sorted(counts.items()):
            print(f"{s:20} {n} checks")
        return 0
    if args.list_categories:
        counts = Counter(cat for ch in all_checks.values() for cat in ch.categories)
        for s, n in sorted(counts.items()):
            print(f"{s:30} {n} checks")
        return 0
    if args.list_compliance:
        for key, fw in frameworks.items():
            covered = len([x for x in fw.checks if x in all_checks])
            print(f"{key:40} {fw.name} (v{fw.version}) - {len(fw.requirements)} requirements, "
                  f"{covered}/{len(fw.checks)} azure checks available")
        return 0
    if args.list_compliance_requirements:
        for name in args.list_compliance_requirements:
            fw = resolve_framework(name, frameworks)
            print(f"# {fw.name} ({fw.key})")
            for r in fw.requirements:
                checks = ", ".join(r.checks) if r.checks else "(manual)"
                print(f"{r.id:22} {r.name}\n{'':22} -> {checks}")
        return 0

    # ---- selection ---------------------------------------------------------
    check_ids = list(args.checks or [])
    if args.checks_file:
        with open(args.checks_file, encoding="utf-8") as fh:
            data = json.load(fh)
        check_ids += data.get("checks", []) if isinstance(data, dict) else data

    selected_frameworks = []
    for name in args.compliance or []:
        try:
            selected_frameworks.append(resolve_framework(name, frameworks))
        except KeyError:
            print(f"error: unknown compliance framework '{name}'. Use --list-compliance.", file=sys.stderr)
            return 1
    compliance_checks = None
    if selected_frameworks:
        compliance_checks = set().union(*(fw.checks for fw in selected_frameworks))

    checks, unknown = select_checks(
        all_checks,
        check_ids=check_ids or None,
        services=args.services,
        severities=args.severity,
        categories=args.categories,
        excluded_checks=args.excluded_checks,
        excluded_services=args.excluded_services,
        compliance_checks=compliance_checks,
    )
    if args.skip_tenant_checks:
        checks = [ch for ch in checks if ch.scope != "tenant"]
    if unknown:
        print(f"warning: checks not implemented / unknown: {', '.join(unknown)}", file=sys.stderr)

    if args.list_checks:
        for ch in checks:
            print(f"[{ch.check_id}] {ch.title} - {ch.service} [{ch.severity}]"
                  + (" (tenant)" if ch.scope == "tenant" else "")
                  + ("" if len(ch.shells) == 2 else f" ({'/'.join(ch.shells)} only)"))
        print(f"\n{len(checks)} checks")
        return 0
    if not checks:
        print("error: no checks selected.", file=sys.stderr)
        return 1

    try:
        shell, shell_exe = resolve_shell(args.shell)
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    missing = [ch.check_id for ch in checks if not ch.script_for(shell)]
    if missing:
        print(f"warning: {len(missing)} checks have no {shell} script and will be reported as ERROR: "
              f"{', '.join(missing[:10])}{' ...' if len(missing) > 10 else ''}", file=sys.stderr)

    # ---- azure session -------------------------------------------------------
    try:
        cloud = get_cloud(args.azure_cloud)
        subscriptions = get_subscriptions(
            ids=args.subscription_ids, names=args.subscription_names, tenant_id=args.tenant_id
        )
    except AzureCliError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    tenant_id = args.tenant_id or subscriptions[0].tenant_id

    with open(args.config_file, encoding="utf-8") as fh:
        config = json.load(fh)
    config = config.get("azure", config)

    if not args.no_banner:
        print(f"azcli-checks {__version__}")
        print(f"  cloud:          {cloud.name} ({cloud.arm_url})")
        print(f"  tenant:         {tenant_id}")
        print(f"  shell:          {shell} ({shell_exe})")
        print(f"  subscriptions:  {', '.join(f'{s.name} ({s.id})' for s in subscriptions)}")
        if args.resource_groups:
            print(f"  resource groups: {', '.join(args.resource_groups)}")
        if selected_frameworks:
            print(f"  compliance:     {', '.join(fw.key for fw in selected_frameworks)}")
        print(f"  checks:         {len(checks)}\n")

    runner = Runner(
        cloud=cloud,
        tenant_id=tenant_id,
        resource_groups=args.resource_groups,
        config=config,
        workers=args.workers,
        timeout=args.timeout,
        mutelist=Mutelist(args.mutelist_file),
        keep_non_rg_findings=not args.only_resource_group_findings,
        shell=shell,
        shell_exe=shell_exe,
    )

    def progress(done, total, check, sub, run):
        status = "ok" if run.returncode == 0 else c("ERROR", f"error rc={run.returncode}")
        where = sub.name if sub else "tenant"
        print(f"  [{done}/{total}] {check.check_id} @ {where} ({run.duration:.1f}s) {status}", file=sys.stderr)

    started = time.time()
    started_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started))
    findings = runner.run(checks, subscriptions, progress=None if args.quiet else progress)

    # compliance tags on findings
    fw_map = defaultdict(lambda: defaultdict(list))
    for fw in frameworks.values():
        for r in fw.requirements:
            for cid in r.checks:
                fw_map[cid][fw.framework].append(r.id)
    for f in findings:
        f.compliance = {k: v for k, v in fw_map.get(f.check_id, {}).items()}

    errored = {f.check_id for f in findings if f.status == "ERROR"}
    report_findings = [f for f in findings if not args.status or f.status in args.status]

    # ---- console ---------------------------------------------------------------
    print()
    for f in report_findings:
        label = "MUTED" if f.muted else f.status
        if args.quiet and label not in ("FAIL", "ERROR"):
            continue
        print(f"{c(label, f'{label:6}')} {f.check_id} | {f.subscription_name} | "
              f"{f.resource_name or f.resource_id} | {f.status_extended}")

    # ---- reports ----------------------------------------------------------------
    os.makedirs(args.output_directory, exist_ok=True)
    base = args.output_filename or f"azcli-checks-{time.strftime('%Y%m%d%H%M%S')}"
    base_path = os.path.join(args.output_directory, base)
    written = []
    checks_by_id = {ch.check_id: ch for ch in checks}
    finished_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    summaries = {}
    compliance = []
    for fw in selected_frameworks:
        summary = compliance_summary(fw, findings, errored)
        summaries[fw.name] = summary
        compliance.append((fw, summary))
        written.extend(write_compliance(fw, summary, findings, base_path))
    if "json" in args.output_formats:
        write_json(report_findings, checks_by_id, base_path + ".json")
        written.append(base_path + ".json")
    if "csv" in args.output_formats:
        write_csv(report_findings, checks_by_id, base_path + ".csv")
        written.append(base_path + ".csv")
    if "junit" in args.output_formats:
        write_junit(report_findings, base_path + ".junit.xml")
        written.append(base_path + ".junit.xml")
    context = {
        "Cloud": cloud.name,
        "Tenant": tenant_id,
        "Subscriptions": ", ".join(s.name for s in subscriptions),
        "Resource groups": ", ".join(args.resource_groups or []) or "all",
        "Frameworks": ", ".join(fw.name for fw in selected_frameworks) or "none",
        "Shell": shell,
        "Started": started_iso,
        "Finished": finished_iso,
    }
    if "html" in args.output_formats:
        data = build_report_data(report_findings, checks, runner.runs, context, compliance)
        write_dashboard(data, base_path + ".html")
        written.append(base_path + ".html")
    if "oscal" in args.output_formats:
        write_oscal(report_findings, checks, context, compliance, started_iso, finished_iso,
                    base_path + ".oscal-ar.json")
        written.append(base_path + ".oscal-ar.json")

    # ---- summary ----------------------------------------------------------------
    counts = Counter("MUTED" if f.muted else f.status for f in findings)
    print(f"\nFinished in {time.time() - started:.0f}s - " + ", ".join(
        f"{c(k)}: {v}" for k, v in sorted(counts.items())) if counts else "\nNo findings.")
    for fw in selected_frameworks:
        t = Counter(r["status"] for r in summaries[fw.name])
        print(f"{fw.name}: " + ", ".join(f"{k}: {v}" for k, v in sorted(t.items())))
    if errored:
        print(f"Checks with errors ({len(errored)}): {', '.join(sorted(errored))}", file=sys.stderr)
    print("Reports:\n  " + "\n  ".join(written))

    if args.fail_on_error and errored:
        return 2
    if counts.get("FAIL") and not args.ignore_exit_code_3:
        return 3
    return 0
