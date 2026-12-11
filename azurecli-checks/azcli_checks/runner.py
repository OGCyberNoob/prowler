"""Executes check scripts and parses their findings."""

import fnmatch
import json
import os
import re
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field

from azcli_checks import LIB_DIR

VALID_STATUS = {"PASS", "FAIL", "MANUAL"}


@dataclass
class Finding:
    check_id: str
    check_title: str
    service: str
    severity: str
    status: str  # PASS | FAIL | MANUAL | ERROR
    status_extended: str
    resource_id: str
    resource_name: str
    location: str
    resource_group: str
    subscription_id: str
    subscription_name: str
    tenant_id: str
    cloud: str
    timestamp: str
    muted: bool = False
    compliance: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


@dataclass
class CheckRun:
    check_id: str
    subscription_id: str
    returncode: int
    duration: float
    stderr: str


def resource_group_of(resource_id: str) -> str:
    m = re.search(r"/resourceGroups/([^/]+)", resource_id or "", re.IGNORECASE)
    return m.group(1) if m else ""


def config_env(config: dict) -> dict:
    env = {}
    for key, value in (config or {}).items():
        name = "AZCC_CFG_" + re.sub(r"[^A-Za-z0-9]", "_", key).upper()
        if isinstance(value, (list, tuple)):
            env[name] = ",".join(str(v) for v in value)
        elif isinstance(value, bool):
            env[name] = "true" if value else "false"
        elif value is None:
            env[name] = ""
        else:
            env[name] = str(value)
    return env


class Mutelist:
    """Simple mutelist:
    {"Mutelist": [{"Checks": ["*"], "Subscriptions": ["*"], "ResourceGroups": ["*"],
                   "Resources": ["regex", ...], "Reason": "..."}]}
    Checks/Subscriptions/ResourceGroups accept shell wildcards; Resources are regexes
    matched against the resource id or name."""

    def __init__(self, path=None):
        self.rules = []
        if path:
            with open(path, encoding="utf-8") as fh:
                self.rules = json.load(fh).get("Mutelist", [])

    @staticmethod
    def _wild(patterns, value):
        patterns = patterns or ["*"]
        return any(fnmatch.fnmatch((value or "").lower(), p.lower()) for p in patterns)

    def is_muted(self, f: Finding) -> bool:
        for r in self.rules:
            if not self._wild(r.get("Checks"), f.check_id):
                continue
            subs = r.get("Subscriptions") or ["*"]
            if not (self._wild(subs, f.subscription_id) or self._wild(subs, f.subscription_name)):
                continue
            if not self._wild(r.get("ResourceGroups"), f.resource_group):
                continue
            resources = r.get("Resources") or [".*"]
            if any(
                re.search(p, f.resource_id or "", re.IGNORECASE)
                or re.search(p, f.resource_name or "", re.IGNORECASE)
                for p in resources
            ):
                return True
        return False


def resolve_shell(requested: str = "auto") -> tuple:
    """Return (shell, executable) for 'bash', 'pwsh' or 'auto'.

    auto: PowerShell on Windows, bash elsewhere (PowerShell when bash is missing).
    AZCC_BASH / AZCC_PWSH override the executable paths."""
    requested = (requested or "auto").lower()
    if requested in ("powershell", "ps", "ps1"):
        requested = "pwsh"

    def find(shell):
        override = os.environ.get("AZCC_PWSH" if shell == "pwsh" else "AZCC_BASH")
        if override:
            return override if (os.path.isfile(override) or shutil.which(override)) else None
        return shutil.which(shell)

    if requested == "auto":
        order = ["pwsh", "bash"] if os.name == "nt" else ["bash", "pwsh"]
        for shell in order:
            exe = find(shell)
            if exe:
                return shell, exe
        raise RuntimeError("neither bash nor PowerShell 7 (pwsh) was found on PATH")
    if requested not in ("bash", "pwsh"):
        raise RuntimeError(f"unknown shell '{requested}' (use bash, pwsh or auto)")
    exe = find(requested)
    if not exe:
        hint = " (install PowerShell 7.3+: https://aka.ms/powershell)" if requested == "pwsh" else ""
        raise RuntimeError(f"{requested} was not found on PATH{hint}")
    return requested, exe


class Runner:
    def __init__(
        self,
        cloud,
        tenant_id,
        resource_groups=None,
        config=None,
        workers=8,
        timeout=900,
        mutelist=None,
        keep_non_rg_findings=True,
        log=print,
        shell="bash",
        shell_exe=None,
    ):
        self.cloud = cloud
        self.tenant_id = tenant_id
        self.resource_groups = [rg for rg in (resource_groups or []) if rg]
        self.config = config or {}
        self.workers = max(1, workers)
        self.timeout = timeout
        self.mutelist = mutelist or Mutelist()
        self.keep_non_rg_findings = keep_non_rg_findings
        self.log = log
        self.shell = shell
        self.shell_exe = shell_exe or shell
        self.runs: list = []

    # -- execution -----------------------------------------------------------
    def _env(self, check, subscription):
        env = dict(os.environ)
        env.update(config_env(self.config))
        env.update(
            {
                "AZCC_LIB": LIB_DIR,
                "CHECK_ID": check.check_id,
                "SUBSCRIPTION_ID": subscription.id if subscription else "",
                "SUBSCRIPTION_NAME": subscription.name if subscription else "",
                "TENANT_ID": self.tenant_id or "",
                "AZCC_CLOUD": self.cloud.name,
                "ARM_URL": self.cloud.arm_url,
                "GRAPH_URL": self.cloud.graph_url,
                "AZCC_RESOURCE_GROUPS": ",".join(self.resource_groups),
                "AZURE_CORE_ONLY_SHOW_ERRORS": "1",
                "AZURE_CORE_COLLECT_TELEMETRY": "0",
                "AZURE_CORE_NO_COLOR": "1",
                "AZURE_EXTENSION_USE_DYNAMIC_INSTALL": "no",
            }
        )
        return env

    def _command(self, script):
        if self.shell == "pwsh":
            return [
                self.shell_exe, "-NoLogo", "-NoProfile", "-NonInteractive",
                "-ExecutionPolicy", "Bypass", "-File", os.path.join(LIB_DIR, "run.ps1"), script,
            ]
        return [self.shell_exe, script]

    def _run_one(self, check, subscription):
        started = time.time()
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        script = check.script_for(self.shell)
        try:
            if not script:
                raise FileNotFoundError(f"check has no {self.shell} script")
            proc = subprocess.run(
                self._command(script),
                env=self._env(check, subscription),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout,
            )
            rc, out, err = proc.returncode, proc.stdout, proc.stderr
        except FileNotFoundError as e:
            rc, out, err = 127, "", f"ERROR: {e}"
        except subprocess.TimeoutExpired as e:
            rc = 124
            out = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
            err = f"timed out after {self.timeout}s"
        duration = time.time() - started

        findings = []
        for line in out.splitlines():
            line = line.rstrip("\r")
            if not line.startswith("AZCC\t"):
                continue
            parts = line.split("\t")
            parts += [""] * (6 - len(parts))
            _, status, rid, rname, loc, msg = parts[:6]
            if status not in VALID_STATUS:
                continue
            findings.append(self._finding(check, subscription, status, rid, rname, loc, msg, timestamp))

        if rc != 0:
            msg = _summarize_error(err) or f"check exited with code {rc}"
            scope = subscription.id if subscription else self.tenant_id
            findings.append(
                self._finding(
                    check,
                    subscription,
                    "ERROR",
                    f"/subscriptions/{subscription.id}" if subscription else f"tenant/{self.tenant_id}",
                    subscription.name if subscription else self.tenant_id,
                    "global",
                    f"Check could not complete for {scope}: {msg}",
                    timestamp,
                )
            )
        run = CheckRun(check.check_id, subscription.id if subscription else "", rc, duration, err)
        return findings, run

    def _finding(self, check, subscription, status, rid, rname, loc, msg, ts):
        f = Finding(
            check_id=check.check_id,
            check_title=check.title,
            service=check.service,
            severity=check.severity,
            status=status,
            status_extended=msg,
            resource_id=rid,
            resource_name=rname,
            location=loc or "global",
            resource_group=resource_group_of(rid),
            subscription_id=subscription.id if subscription else "",
            subscription_name=subscription.name if subscription else f"Tenant: {self.tenant_id}",
            tenant_id=self.tenant_id or "",
            cloud=self.cloud.name,
            timestamp=ts,
        )
        f.muted = status != "ERROR" and self.mutelist.is_muted(f)
        return f

    def _in_scope(self, f: Finding) -> bool:
        if not self.resource_groups or f.status == "ERROR":
            return True
        if not f.resource_group:  # subscription/tenant level finding
            return self.keep_non_rg_findings
        return f.resource_group.lower() in {rg.lower() for rg in self.resource_groups}

    def run(self, checks, subscriptions, progress=None):
        tasks = []
        for check in checks:
            if check.scope == "tenant":
                tasks.append((check, None))
            else:
                tasks.extend((check, s) for s in subscriptions)

        findings = []
        done = 0
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            futures = {pool.submit(self._run_one, c, s): (c, s) for c, s in tasks}
            for fut in as_completed(futures):
                check, sub = futures[fut]
                result, run = fut.result()
                self.runs.append(run)
                findings.extend(f for f in result if self._in_scope(f))
                done += 1
                if progress:
                    progress(done, len(tasks), check, sub, run)
        findings.sort(key=lambda f: (f.service, f.check_id, f.subscription_id, f.resource_id))
        return findings


def _summarize_error(stderr: str) -> str:
    lines = [ln.strip() for ln in (stderr or "").splitlines() if ln.strip()]
    errors = [ln for ln in lines if "ERROR" in ln.upper()]
    text = (errors[-1] if errors else (lines[-1] if lines else ""))
    return text[:500]
