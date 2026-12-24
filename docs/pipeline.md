# Secretless DevSecOps pipeline

The scanner runs every night in GitHub Actions and signs in to Microsoft Entra ID **without any stored secret**, using workload identity federation (OIDC). Every push is gated by unit tests, secret scanning and infrastructure-as-code checks.

## How the pieces fit

```
GitHub Actions job (environment: scan)
   │ 1. asks GitHub for an OIDC token (sub = repo:atharvanile-dev/entra-hygiene-scanner:environment:scan)
   ▼
Entra ID  ── federated credential trusts exactly that subject ──> issues an access token
   │
   ├─ 2. Key Vault (RBAC): read alert-webhook-url  (role: Key Vault Secrets User only)
   ├─ 3. Microsoft Graph: scan with Application.Read.All (read-only)
   └─ 4. report artifact + job summary; run fails and alerts when findings exist
```

| Control | How it is enforced |
| --- | --- |
| No secrets in GitHub | Workload identity federation; GitHub holds only IDs as plain variables |
| Token only for this repo and environment | Federated credential subject `repo:<owner>/<repo>:environment:scan` |
| Least privilege | Graph `Application.Read.All` (read-only); Key Vault `Secrets User` on one vault |
| Admin rights stay out of CI | Terraform for identities and permissions runs locally by an admin, not in the pipeline |
| Accountable identity | The CI app and service principal are created with an owner |
| Secret hygiene | Key Vault in RBAC mode, purge protection, secret with an expiry date |
| Shift-left gates | `pytest`, `gitleaks` (full history), `terraform fmt/validate`, `checkov` on every push |
| Risk acceptance is explicit | Checkov skips carry a written reason in the code |

## Set up

### 1. Install Terraform (once)

```bash
brew tap hashicorp/tap
brew install hashicorp/tap/terraform
terraform -version
```

### 2. Create the CI identity and Key Vault

```bash
az login
cd infra
terraform init
terraform apply -var "subscription_id=$(az account show --query id -o tsv)"
```

Type `yes` when asked. If the Key Vault secret step fails with 403 Forbidden, wait a minute and run the same `terraform apply` again (role assignments take time to propagate).

Keep the outputs; you need them in step 3:

```bash
terraform output
```

### 3. Configure GitHub (no secrets, only variables)

```bash
gh api -X PUT repos/atharvanile-dev/entra-hygiene-scanner/environments/scan
for v in AZURE_CLIENT_ID AZURE_TENANT_ID AZURE_SUBSCRIPTION_ID KEY_VAULT_NAME; do
  gh variable set "$v" --env scan --body "$(terraform output -raw $v)"
done
```

Optional, in GitHub: Settings > Environments > scan > Deployment branches: allow `main` only, and add yourself as a required reviewer if you want a manual approval gate on each run.

### 4. Run it

```bash
cd ..
git add . && git commit -m "Secretless CI pipeline with OIDC, Key Vault and security gates" && git push
gh workflow run entra-hygiene-scan
gh run watch
```

The scan run is expected to **fail** while the test apps exist: failing on findings is the alert. Open the run to see the job summary and download the report artifact.

### Clean up

```bash
cd infra && terraform destroy -var "subscription_id=$(az account show --query id -o tsv)"
```

Purge protection keeps the deleted vault name reserved for 7 days.
