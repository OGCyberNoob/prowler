"""Compliance frameworks.

Accepts the two JSON layouts Prowler uses, so framework files can be copied
straight from prowler/compliance:

* universal layout (e.g. fedramp_20x_*):
    {"framework", "name", "version", "requirements": [
        {"id", "name", "description", "attributes": {...},
         "checks": {"azure": [...]}}]}
  `checks` may also be a plain list of check ids.

* legacy per-provider layout (e.g. cis_4.0_azure.json):
    {"Framework", "Version", "Provider", "Requirements": [
        {"Id", "Description", "Attributes": [{...}], "Checks": [...]}]}
"""

import glob
import json
import os
from dataclasses import dataclass, field

from azcli_checks import COMPLIANCE_DIR


@dataclass
class Requirement:
    id: str
    name: str
    description: str
    attributes: dict
    checks: list


@dataclass
class Framework:
    key: str  # file name without .json, used on the command line
    framework: str
    name: str
    version: str
    description: str
    group_by: str
    requirements: list = field(default_factory=list)

    @property
    def checks(self) -> set:
        result = set()
        for r in self.requirements:
            result.update(r.checks)
        return result


def _azure_checks(raw) -> list:
    if raw is None:
        return []
    if isinstance(raw, dict):
        return list(raw.get("azure", []) or [])
    return list(raw)


def parse_framework(path: str) -> Framework:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    key = os.path.splitext(os.path.basename(path))[0]

    if "requirements" in data:  # universal layout
        group_by = (
            data.get("outputs", {}).get("table_config", {}).get("group_by", "")
        )
        reqs = [
            Requirement(
                id=r.get("id", ""),
                name=r.get("name", ""),
                description=r.get("description", ""),
                attributes=r.get("attributes", {}) or {},
                checks=_azure_checks(r.get("checks")),
            )
            for r in data["requirements"]
        ]
        return Framework(
            key=key,
            framework=data.get("framework", key),
            name=data.get("name", key),
            version=str(data.get("version", "")),
            description=data.get("description", ""),
            group_by=group_by,
            requirements=reqs,
        )

    # legacy layout
    reqs = []
    for r in data.get("Requirements", []):
        attrs = r.get("Attributes") or [{}]
        attributes = attrs[0] if isinstance(attrs, list) and attrs else {}
        reqs.append(
            Requirement(
                id=r.get("Id", ""),
                name=r.get("Name", "") or r.get("Id", ""),
                description=r.get("Description", ""),
                attributes={
                    k: v for k, v in attributes.items() if not isinstance(v, (list, dict))
                },
                checks=_azure_checks(r.get("Checks")),
            )
        )
    return Framework(
        key=key,
        framework=data.get("Framework", key),
        name=data.get("Name", key),
        version=str(data.get("Version", "")),
        description=data.get("Description", ""),
        group_by="Section",
        requirements=reqs,
    )


def load_frameworks(compliance_dir: str = COMPLIANCE_DIR) -> dict:
    frameworks = {}
    for path in sorted(glob.glob(os.path.join(compliance_dir, "*.json"))):
        fw = parse_framework(path)
        frameworks[fw.key] = fw
    return frameworks


def resolve_framework(name: str, frameworks: dict) -> Framework:
    """Resolve a framework by key, by framework id, or by a path to a JSON file."""
    if os.path.isfile(name):
        return parse_framework(name)
    if name in frameworks:
        return frameworks[name]
    if name.endswith(".json") and name[:-5] in frameworks:
        return frameworks[name[:-5]]
    for fw in frameworks.values():
        if fw.framework.lower() == name.lower():
            return fw
    raise KeyError(name)


def requirement_status(req: Requirement, findings_by_check: dict, errored: set) -> str:
    """FAIL if any mapped finding fails; ERROR if a mapped check errored;
    PASS if at least one finding passed; MANUAL if nothing is automated;
    NOT_APPLICABLE if the mapped checks found no in-scope resources."""
    if not req.checks:
        return "MANUAL"
    statuses = []
    for cid in req.checks:
        statuses.extend(f.status for f in findings_by_check.get(cid, []) if not f.muted)
    if "FAIL" in statuses:
        return "FAIL"
    if any(cid in errored for cid in req.checks):
        return "ERROR"
    if "PASS" in statuses:
        return "PASS"
    if "MANUAL" in statuses:
        return "MANUAL"
    return "NOT_APPLICABLE"
