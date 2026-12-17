#!/usr/bin/env bash
# Creates deliberately risky test apps in YOUR OWN TEST TENANT so the scanner has
# something to find. Run after `az login` as the tenant's Global Administrator.
# Clean up afterwards with setup/cleanup_test_data.sh.
set -euo pipefail

GRAPH_API=00000003-0000-0000-c000-000000000000
DIRECTORY_READWRITE_ALL=19dbc75e-c2e2-444c-a770-ec69d8559fc7   # high-risk, test only
SOON=$(date -u -d "+5 days" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+5d +%Y-%m-%dT%H:%M:%SZ)
ME=$(az ad signed-in-user show --query id -o tsv)

echo "1) App with a secret expiring in 5 days"
A1=$(az ad app create --display-name "test-payroll-sync" --query appId -o tsv)
az ad app credential reset --id "$A1" --display-name prod-secret --end-date "$SOON" --append -o none

echo "2) App with no owner"
A2=$(az ad app create --display-name "test-legacy-hr-connector" --query appId -o tsv)
az ad app owner remove --id "$A2" --owner-object-id "$ME" || true

echo "3) App with a high-risk Graph application permission (admin consented)"
A3=$(az ad app create --display-name "test-overprivileged-bot" --query appId -o tsv)
az ad sp create --id "$A3" -o none
az ad app permission add --id "$A3" --api "$GRAPH_API" --api-permissions "${DIRECTORY_READWRITE_ALL}=Role" -o none
sleep 20  # give Entra time to replicate before consent
az ad app permission admin-consent --id "$A3"

echo "Done. Test apps: $A1 $A2 $A3"
