"""Thin helpers around the Azure CLI for session discovery (cloud, subscriptions)."""

import json
import shutil
import subprocess
from dataclasses import dataclass

CLOUD_ALIASES = {
    "azurecloud": "AzureCloud",
    "commercial": "AzureCloud",
    "public": "AzureCloud",
    "azureusgovernment": "AzureUSGovernment",
    "gov": "AzureUSGovernment",
    "usgov": "AzureUSGovernment",
    "azurechinacloud": "AzureChinaCloud",
}

# Fallbacks if `az cloud show` lacks an endpoint (older CLIs).
DEFAULT_ENDPOINTS = {
    "AzureCloud": ("https://management.azure.com", "https://graph.microsoft.com"),
    "AzureUSGovernment": (
        "https://management.usgovcloudapi.net",
        "https://graph.microsoft.us",
    ),
    "AzureChinaCloud": (
        "https://management.chinacloudapi.cn",
        "https://microsoftgraph.chinacloudapi.cn",
    ),
}


class AzureCliError(RuntimeError):
    pass


@dataclass
class CloudContext:
    name: str
    arm_url: str
    graph_url: str


@dataclass
class Subscription:
    id: str
    name: str
    tenant_id: str


def az_json(*args, timeout=120):
    az = shutil.which("az")  # full path: on Windows this resolves az.cmd
    if not az:
        raise AzureCliError("Azure CLI (az) not found in PATH.")
    proc = subprocess.run(
        [az, *args, "--only-show-errors", "-o", "json"],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise AzureCliError(proc.stderr.strip() or f"az {' '.join(args)} failed")
    return json.loads(proc.stdout or "null")


def normalize_cloud(name: str) -> str:
    return CLOUD_ALIASES.get(name.lower().replace("-", "").replace("_", ""), name)


def get_cloud(requested: str = None) -> CloudContext:
    """Return the active az cloud, verifying it matches the requested one."""
    cloud = az_json("cloud", "show")
    active = cloud.get("name")
    if requested:
        wanted = normalize_cloud(requested)
        if wanted.lower() != (active or "").lower():
            raise AzureCliError(
                f"Requested cloud '{wanted}' but the Azure CLI is set to '{active}'.\n"
                f"Run:  az cloud set --name {wanted} && az login\n"
                "(or keep one AZURE_CONFIG_DIR per cloud and export the one you need)."
            )
    endpoints = cloud.get("endpoints", {}) or {}
    default_arm, default_graph = DEFAULT_ENDPOINTS.get(
        active, DEFAULT_ENDPOINTS["AzureCloud"]
    )
    arm = (endpoints.get("resourceManager") or default_arm).rstrip("/")
    graph = (endpoints.get("microsoftGraphResourceId") or default_graph).rstrip("/")
    return CloudContext(active, arm, graph)


def get_subscriptions(ids=None, names=None, tenant_id=None, all_tenants=False) -> list:
    """Enabled subscriptions visible to the logged-in identity, optionally filtered."""
    accounts = az_json("account", "list") or []
    if not accounts:
        raise AzureCliError("No subscriptions found. Run `az login` first.")
    default = next((a for a in accounts if a.get("isDefault")), accounts[0])
    if not tenant_id and not all_tenants and not ids:
        tenant_id = default.get("tenantId")

    subs = []
    for a in accounts:
        if a.get("state") != "Enabled":
            continue
        if tenant_id and a.get("tenantId") != tenant_id:
            continue
        subs.append(Subscription(a["id"], a.get("name", a["id"]), a.get("tenantId", "")))

    if ids or names:
        wanted_ids = {i.lower() for i in (ids or [])}
        wanted_names = {n.lower() for n in (names or [])}
        subs = [
            s for s in subs if s.id.lower() in wanted_ids or s.name.lower() in wanted_names
        ]
        found = {s.id.lower() for s in subs} | {s.name.lower() for s in subs}
        missing = (wanted_ids | wanted_names) - found
        if missing:
            raise AzureCliError(
                "Subscriptions not found or not enabled for this login: "
                + ", ".join(sorted(missing))
            )
    if not subs:
        raise AzureCliError("No enabled subscriptions matched the selection.")
    return subs
