"""azcli-checks: Azure security checks implemented with the Azure CLI.

The Python package only orchestrates: it discovers checks, selects
subscriptions / resource groups / clouds, runs each check script (bash or PowerShell + az),
collects findings, maps them to compliance frameworks and writes reports.
Pass/fail decisions are made by the check scripts themselves.
"""

import os

__version__ = "1.0.0"

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKS_DIR = os.path.join(ROOT_DIR, "checks")
COMPLIANCE_DIR = os.path.join(ROOT_DIR, "compliance")
LIB_DIR = os.path.join(ROOT_DIR, "lib")
DEFAULT_CONFIG = os.path.join(ROOT_DIR, "config", "config.json")
