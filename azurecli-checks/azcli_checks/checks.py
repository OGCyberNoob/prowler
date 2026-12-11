"""Check discovery: checks/<service>/<check_id>/<check_id>.{sh,ps1,metadata.json}.

Every check has a bash script (.sh) and/or a PowerShell script (.ps1); the
runner uses the one for the selected shell (--shell)."""

import json
import os
from dataclasses import dataclass, field

from azcli_checks import CHECKS_DIR

SEVERITIES = ["critical", "high", "medium", "low", "informational"]


@dataclass
class Check:
    check_id: str
    service: str
    script: str  # bash script ('' if the check has none)
    metadata: dict = field(default_factory=dict)
    ps_script: str = ""  # PowerShell script ('' if the check has none)

    def script_for(self, shell: str) -> str:
        return self.ps_script if shell == "pwsh" else self.script

    @property
    def shells(self) -> list:
        return [s for s, path in (("bash", self.script), ("pwsh", self.ps_script)) if path]

    @property
    def severity(self) -> str:
        return (self.metadata.get("Severity") or "medium").lower()

    @property
    def title(self) -> str:
        return self.metadata.get("CheckTitle", self.check_id)

    @property
    def scope(self) -> str:
        """'subscription' (run once per subscription) or 'tenant' (run once)."""
        return self.metadata.get("AzCliScope", "subscription")

    @property
    def categories(self) -> list:
        return self.metadata.get("Categories", [])


def load_checks(checks_dir: str = CHECKS_DIR) -> dict:
    """Return {check_id: Check} for every check that has a script (.sh or .ps1) and metadata."""
    checks = {}
    if not os.path.isdir(checks_dir):
        return checks
    for service in sorted(os.listdir(checks_dir)):
        service_dir = os.path.join(checks_dir, service)
        if not os.path.isdir(service_dir):
            continue
        for check_id in sorted(os.listdir(service_dir)):
            check_dir = os.path.join(service_dir, check_id)
            script = os.path.join(check_dir, f"{check_id}.sh")
            ps_script = os.path.join(check_dir, f"{check_id}.ps1")
            meta_path = os.path.join(check_dir, f"{check_id}.metadata.json")
            script = script if os.path.isfile(script) else ""
            ps_script = ps_script if os.path.isfile(ps_script) else ""
            if not (script or ps_script) or not os.path.isfile(meta_path):
                continue
            with open(meta_path, encoding="utf-8") as fh:
                metadata = json.load(fh)
            checks[check_id] = Check(check_id, service, script, metadata, ps_script)
    return checks


def select_checks(
    all_checks: dict,
    check_ids=None,
    services=None,
    severities=None,
    categories=None,
    excluded_checks=None,
    excluded_services=None,
    compliance_checks=None,
) -> tuple:
    """Filter checks. Returns (selected list, unknown requested ids)."""
    unknown = []
    if check_ids:
        selected = []
        for cid in check_ids:
            if cid in all_checks:
                selected.append(all_checks[cid])
            else:
                unknown.append(cid)
    else:
        selected = list(all_checks.values())

    if compliance_checks is not None:
        if check_ids:
            selected = [c for c in selected if c.check_id in compliance_checks]
        else:
            selected = [all_checks[c] for c in sorted(compliance_checks) if c in all_checks]
            unknown.extend(sorted(c for c in compliance_checks if c not in all_checks))
    if services:
        wanted = {s.lower() for s in services}
        selected = [c for c in selected if c.service.lower() in wanted]
    if severities:
        wanted = {s.lower() for s in severities}
        selected = [c for c in selected if c.severity in wanted]
    if categories:
        wanted = {s.lower() for s in categories}
        selected = [c for c in selected if wanted & {x.lower() for x in c.categories}]
    if excluded_checks:
        selected = [c for c in selected if c.check_id not in set(excluded_checks)]
    if excluded_services:
        wanted = {s.lower() for s in excluded_services}
        selected = [c for c in selected if c.service.lower() not in wanted]
    # de-duplicate, stable order
    seen, result = set(), []
    for c in selected:
        if c.check_id not in seen:
            seen.add(c.check_id)
            result.append(c)
    return result, unknown
