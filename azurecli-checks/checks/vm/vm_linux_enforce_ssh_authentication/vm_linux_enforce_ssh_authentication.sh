#!/usr/bin/env bash
# vm_linux_enforce_ssh_authentication
# Only VMs with osProfile.linuxConfiguration are evaluated. PASS when
# disablePasswordAuthentication is true (SSH keys only).
source "${AZCC_LIB:?}/common.sh"

az_tsv vm list --subscription "$SUBSCRIPTION_ID" --query "[?osProfile.linuxConfiguration].[
  (osProfile.linuxConfiguration.disablePasswordAuthentication == \`true\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['VM ', name, ' has password authentication ',
            (osProfile.linuxConfiguration.disablePasswordAuthentication == \`true\` && 'disabled (SSH key authentication enforced).')
              || 'enabled (password-based SSH allowed).'])
]" | emit_rows
