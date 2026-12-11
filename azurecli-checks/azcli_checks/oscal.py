"""OSCAL 1.1.2 Assessment Results (JSON).

Mapping
-------
* result               one per scan (start/end, cloud, tenant, subscriptions).
* local inventory      one inventory-item per assessed Azure resource
                       (asset-id = Azure resource id), deterministic UUIDs so the
                       same resource keeps its UUID across scans.
* observations         one per finding (method TEST, subject = inventory item).
* findings             one per check (target objective-id = check id) and, when
                       --compliance is used, one per framework requirement
                       (target objective-id = requirement id), each linked to the
                       observations of its checks.
* reviewed-controls    NIST SP 800-53 controls named by the selected frameworks'
                       requirements (e.g. FedRAMP 20x KSI "NISTControls"), else include-all.

Status: FAIL -> not-satisfied/fail; PASS -> satisfied/pass; ERROR, MANUAL and
NOT_APPLICABLE -> not-satisfied/other with an azcc:status prop and remarks, so
nothing unverified is reported as satisfied.
"""

import json
import re
import uuid
from collections import defaultdict

from azcli_checks import __version__

OSCAL_VERSION = "1.1.2"
NS = "https://azcli-checks.local/ns/oscal"
UUID_NS = uuid.UUID("6f1f1c2e-6b0e-4c55-9a39-2f5d6a0b7c11")
_TOKEN_RE = re.compile(r"[^A-Za-z0-9_.\-]")


def _uuid(*parts) -> str:
    return str(uuid.uuid5(UUID_NS, "|".join(str(p) for p in parts)))


def _token(value: str) -> str:
    t = _TOKEN_RE.sub("-", value or "x")
    if not re.match(r"[A-Za-z_]", t):
        t = "id-" + t
    return t


def _prop(name, value, ns=NS, cls=None):
    value = str(value if value is not None else "").strip()
    if not value:
        return None
    p = {"name": name, "value": value}
    if ns:
        p["ns"] = ns
    if cls:
        p["class"] = cls
    return p


def _props(*items):
    return [p for p in items if p]


def _state(status: str):
    if status == "PASS":
        return {"state": "satisfied", "reason": "pass"}
    if status == "FAIL":
        return {"state": "not-satisfied", "reason": "fail"}
    return {"state": "not-satisfied", "reason": "other"}


_STATUS_REMARKS = {
    "ERROR": "The automated check could not complete (see observations); manual verification required.",
    "MANUAL": "No automated Azure CLI check covers this objective; manual evidence required.",
    "NOT_APPLICABLE": "The mapped checks found no in-scope resources.",
    "NO_RESOURCES": "The check found no in-scope resources.",
}


def _nist_controls(text: str):
    """'AC-2, CM-8.1, SI-4(4)' -> ['ac-2', 'cm-8.1', 'si-4.4']"""
    out = []
    for raw in re.split(r"[,;]\s*", text or ""):
        raw = raw.strip().lower()
        m = re.match(r"^([a-z]{2})-(\d+)(?:[.(](\d+)\)?)?$", raw)
        if m:
            out.append(f"{m.group(1)}-{m.group(2)}" + (f".{m.group(3)}" if m.group(3) else ""))
    return out


def build_assessment_results(findings, checks, context, compliance, started, finished):
    """compliance: list of (framework, summary)."""
    inventory = {}
    observations = []
    obs_by_check = defaultdict(list)

    for f in findings:
        key = f.resource_id or f"{f.subscription_id}/{f.resource_name}"
        inv_uuid = _uuid("resource", key.lower())
        if inv_uuid not in inventory:
            inventory[inv_uuid] = {
                "uuid": inv_uuid,
                "description": f.resource_name or key,
                "props": _props(
                    _prop("asset-id", key, ns=None),
                    _prop("azure-resource-name", f.resource_name),
                    _prop("azure-subscription-id", f.subscription_id),
                    _prop("azure-subscription-name", f.subscription_name),
                    _prop("azure-resource-group", f.resource_group),
                    _prop("azure-location", f.location),
                    _prop("azure-cloud", f.cloud),
                ),
            }
        status = "MUTED" if f.muted else f.status
        obs_uuid = str(uuid.uuid4())
        obs = {
            "uuid": obs_uuid,
            "title": f"{f.check_title} - {f.resource_name or key}",
            "description": f.status_extended or f.check_title,
            "props": _props(
                _prop("check-id", f.check_id),
                _prop("status", status),
                _prop("severity", f.severity),
                _prop("service", f.service),
                _prop("muted", "true" if f.muted else ""),
            ),
            "methods": ["TEST"],
            "types": ["finding"] if status == "FAIL" else ["control-objective"],
            "subjects": [{"subject-uuid": inv_uuid, "type": "inventory-item", "title": f.resource_name or key}],
            "collected": f.timestamp,
        }
        observations.append(obs)
        if not f.muted:
            obs_by_check[f.check_id].append((obs_uuid, f.status))

    out_findings = []
    # per check
    for ch in checks:
        statuses = [s for _, s in obs_by_check.get(ch.check_id, [])]
        if "FAIL" in statuses:
            status = "FAIL"
        elif "ERROR" in statuses:
            status = "ERROR"
        elif "PASS" in statuses:
            status = "PASS"
        elif "MANUAL" in statuses:
            status = "MANUAL"
        else:
            status = "NO_RESOURCES"
        fnd = {
            "uuid": _uuid("check-finding", ch.check_id, started),
            "title": ch.title,
            "description": ch.metadata.get("Description") or ch.title,
            "props": _props(
                _prop("check-id", ch.check_id),
                _prop("status", status),
                _prop("severity", ch.severity),
                _prop("service", ch.service),
                _prop("failed-resources", sum(1 for s in statuses if s == "FAIL") or ""),
                _prop("passed-resources", sum(1 for s in statuses if s == "PASS") or ""),
            ),
            "target": {
                "type": "objective-id",
                "target-id": _token(ch.check_id),
                "title": ch.title,
                "status": _state(status),
            },
        }
        if status in _STATUS_REMARKS:
            fnd["remarks"] = _STATUS_REMARKS[status]
        related = [{"observation-uuid": u} for u, _ in obs_by_check.get(ch.check_id, [])]
        if related:
            fnd["related-observations"] = related
        out_findings.append(fnd)

    # per compliance requirement
    controls = []
    for fw, summary in compliance:
        for req, s in zip(fw.requirements, summary):
            for c in _nist_controls(str(req.attributes.get("NISTControls", ""))):
                if c not in controls:
                    controls.append(c)
            fnd = {
                "uuid": _uuid("req-finding", fw.key, req.id, started),
                "title": f"{fw.framework} {req.id}: {req.name}".strip(),
                "description": req.description or req.name or req.id,
                "props": _props(
                    _prop("framework", fw.framework),
                    _prop("framework-version", fw.version),
                    _prop("requirement-id", req.id),
                    _prop("status", s["status"]),
                    _prop("checks", ", ".join(req.checks)),
                    *[_prop(_token("attr-" + k), v) for k, v in req.attributes.items()],
                ),
                "target": {
                    "type": "objective-id",
                    "target-id": _token(req.id),
                    "title": req.name or req.id,
                    "status": _state(s["status"]),
                },
            }
            if s["status"] in _STATUS_REMARKS:
                fnd["remarks"] = _STATUS_REMARKS[s["status"]]
            related = [{"observation-uuid": u} for cid in req.checks for u, _ in obs_by_check.get(cid, [])]
            if related:
                fnd["related-observations"] = related
            out_findings.append(fnd)

    reviewed = (
        {"control-selections": [{"include-controls": [{"control-id": c} for c in controls]}]}
        if controls
        else {"control-selections": [{"include-all": {}}]}
    )

    result = {
        "uuid": str(uuid.uuid4()),
        "title": "Azure configuration assessment (azcli-checks)",
        "description": "Automated assessment of Azure resource configuration using Azure CLI checks.",
        "start": started,
        "end": finished,
        "props": _props(*[_prop(_token(k.lower().replace(" ", "-")), v) for k, v in context.items()]),
        "reviewed-controls": reviewed,
    }
    if inventory:
        result["local-definitions"] = {"inventory-items": list(inventory.values())}
    if observations:
        result["observations"] = observations
    if out_findings:
        result["findings"] = out_findings

    return {
        "assessment-results": {
            "uuid": str(uuid.uuid4()),
            "metadata": {
                "title": "azcli-checks Assessment Results",
                "last-modified": finished,
                "version": __version__,
                "oscal-version": OSCAL_VERSION,
                "props": _props(*[_prop("framework", fw.framework) for fw, _ in compliance]),
                "remarks": "Generated by azcli-checks. Statuses are produced by Azure CLI checks; "
                "ERROR/MANUAL/NOT_APPLICABLE objectives are reported as not-satisfied with reason 'other'.",
            },
            "import-ap": {"href": "#azcli-checks-assessment-plan"},
            "results": [result],
        }
    }


def write_oscal(findings, checks, context, compliance, started, finished, path):
    doc = build_assessment_results(findings, checks, context, compliance, started, finished)
    # drop empty props arrays (OSCAL requires minItems 1)
    def _clean(o):
        if isinstance(o, dict):
            return {k: _clean(v) for k, v in o.items() if not (k == "props" and not v)}
        if isinstance(o, list):
            return [_clean(v) for v in o]
        return o

    with open(path, "w", encoding="utf-8") as fh:
        json.dump(_clean(doc), fh, indent=2)
