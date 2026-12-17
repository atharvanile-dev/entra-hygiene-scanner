#!/usr/bin/env bash
# Deletes the test apps created by seed_test_data.sh.
set -euo pipefail
for name in test-payroll-sync test-legacy-hr-connector test-overprivileged-bot; do
  for id in $(az ad app list --display-name "$name" --query "[].id" -o tsv); do
    az ad app delete --id "$id" && echo "Deleted $name"
  done
done
