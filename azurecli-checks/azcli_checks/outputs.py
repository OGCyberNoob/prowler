"""Report writers: json, csv, html, junit and compliance reports."""

import csv
import json
import os
from collections import Counter, defaultdict
from xml.sax.saxutils import escape as xml_escape

from azcli_checks.compliance import requirement_status

FINDING_COLUMNS = [
    "timestamp",
    "cloud",
    "tenant_id",
    "subscription_id",
    "subscription_name",
    "resource_group",
    "check_id",
    "check_title",
    "service",
    "severity",
    "status",
    "muted",
    "status_extended",
    "resource_id",
    "resource_name",
    "location",
    "compliance",
]


def _compliance_str(f):
    return " | ".join(f"{k}: {', '.join(v)}" for k, v in sorted(f.compliance.items()))


def write_json(findings, checks_by_id, path):
    data = []
    for f in findings:
        d = f.to_dict()
        meta = checks_by_id.get(f.check_id)
        if meta:
            m = meta.metadata
            d["risk"] = m.get("Risk", "")
            d["remediation"] = m.get("Remediation", {})
            d["categories"] = m.get("Categories", [])
            d["resource_type"] = m.get("ResourceType", "")
        data.append(d)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def write_csv(findings, checks_by_id, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, delimiter=";")
        w.writerow([c.upper() for c in FINDING_COLUMNS] + ["RISK", "REMEDIATION_CLI", "REMEDIATION_TEXT"])
        for f in findings:
            d = f.to_dict()
            d["compliance"] = _compliance_str(f)
            m = checks_by_id[f.check_id].metadata if f.check_id in checks_by_id else {}
            rem = m.get("Remediation", {})
            w.writerow(
                [d[c] for c in FINDING_COLUMNS]
                + [
                    m.get("Risk", ""),
                    rem.get("Code", {}).get("CLI", ""),
                    rem.get("Recommendation", {}).get("Text", ""),
                ]
            )


def write_junit(findings, path):
    """JUnit XML: one testcase per finding (FAIL -> failure, ERROR -> error).
    Publish with Azure DevOps PublishTestResults or any JUnit viewer."""
    by_check = defaultdict(list)
    for f in findings:
        by_check[(f.service, f.check_id)].append(f)
    lines = ['<?xml version="1.0" encoding="UTF-8"?>', "<testsuites>"]
    for (service, check_id), items in sorted(by_check.items()):
        fails = sum(1 for f in items if f.status == "FAIL" and not f.muted)
        errors = sum(1 for f in items if f.status == "ERROR")
        skipped = sum(1 for f in items if f.status == "MANUAL" or f.muted)
        lines.append(
            f'  <testsuite name="{xml_escape(service + "." + check_id)}" tests="{len(items)}" '
            f'failures="{fails}" errors="{errors}" skipped="{skipped}">'
        )
        for f in items:
            name = xml_escape(f"{f.subscription_name} / {f.resource_name or f.resource_id}", {'"': "&quot;"})
            lines.append(f'    <testcase classname="{xml_escape(check_id)}" name="{name}">')
            msg = xml_escape(f.status_extended, {'"': "&quot;"})
            if f.status == "FAIL" and not f.muted:
                lines.append(f'      <failure type="{f.severity}" message="{msg}">{xml_escape(f.resource_id)}</failure>')
            elif f.status == "ERROR":
                lines.append(f'      <error message="{msg}"/>')
            elif f.status == "MANUAL" or f.muted:
                lines.append(f'      <skipped message="{"muted: " if f.muted else ""}{msg}"/>')
            lines.append("    </testcase>")
        lines.append("  </testsuite>")
    lines.append("</testsuites>")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def compliance_summary(framework, findings, errored_checks):
    by_check = defaultdict(list)
    for f in findings:
        by_check[f.check_id].append(f)
    result = []
    for r in framework.requirements:
        result.append(
            {
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "group": str(r.attributes.get(framework.group_by, "")) if framework.group_by else "",
                "attributes": r.attributes,
                "checks": r.checks,
                "status": requirement_status(r, by_check, errored_checks),
                "findings": {
                    s: sum(1 for cid in r.checks for f in by_check.get(cid, []) if f.status == s and not f.muted)
                    for s in ("PASS", "FAIL", "MANUAL", "ERROR")
                },
            }
        )
    return result


def write_compliance(framework, summary, findings, base_path):
    """<base>_<framework>.csv (one row per requirement x finding, Prowler-style)
    and <base>_<framework>.json (requirement-level status)."""
    by_check = defaultdict(list)
    for f in findings:
        by_check[f.check_id].append(f)
    attr_keys = sorted({k for r in framework.requirements for k in r.attributes})
    csv_path = f"{base_path}_{framework.key}.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, delimiter=";")
        w.writerow(
            ["FRAMEWORK", "VERSION", "REQUIREMENT_ID", "REQUIREMENT_NAME", "REQUIREMENT_DESCRIPTION"]
            + [f"ATTR_{k.upper()}" for k in attr_keys]
            + ["REQUIREMENT_STATUS", "CHECK_ID", "STATUS", "MUTED", "SUBSCRIPTION_ID", "SUBSCRIPTION_NAME",
               "RESOURCE_GROUP", "RESOURCE_ID", "RESOURCE_NAME", "LOCATION", "STATUS_EXTENDED"]
        )
        for req, s in zip(framework.requirements, summary):
            base = [framework.framework, framework.version, req.id, req.name, req.description] + [
                req.attributes.get(k, "") for k in attr_keys
            ] + [s["status"]]
            rows = [f for cid in req.checks for f in by_check.get(cid, [])]
            if not rows:
                w.writerow(base + [", ".join(req.checks), s["status"], "", "", "", "", "", "", "", ""])
            for f in rows:
                w.writerow(
                    base
                    + [f.check_id, f.status, f.muted, f.subscription_id, f.subscription_name, f.resource_group,
                       f.resource_id, f.resource_name, f.location, f.status_extended]
                )
    json_path = f"{base_path}_{framework.key}.json"
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(
            {
                "framework": framework.framework,
                "name": framework.name,
                "version": framework.version,
                "totals": dict(Counter(s["status"] for s in summary)),
                "requirements": summary,
            },
            fh,
            indent=2,
        )
    return csv_path, json_path
