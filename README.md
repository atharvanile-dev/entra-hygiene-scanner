# Entra ID Identity Hygiene Scanner

Finds risky **non-human identities** in a Microsoft Entra ID tenant:

| Check | Why it matters |
| --- | --- |
| App secrets and certificates expired or expiring within N days | Expired credentials cause outages; long-lived secrets are a leak risk |
| App registrations with no owners | Nobody is accountable for rotating or retiring them |
| Service principals with high-risk Microsoft Graph application permissions | Tenant-wide write or data access if the credential leaks |

Built two ways: **Python** (OAuth 2.0 client credentials with a certificate, via MSAL and raw Graph REST) and **PowerShell** (Microsoft Graph PowerShell SDK).

## Security design

- **Certificate authentication, no client secret.** The private key stays on the machine running the scan.
- **Least privilege.** The scanner needs only the read-only `Application.Read.All` application permission.
- **Graph best practice.** Paging with `@odata.nextLink`, throttling handled with `Retry-After`, `$select` to fetch only needed fields.
- **Pipeline-ready.** Exit code `1` when findings exist, so CI can fail or alert.

```
scanner.py  ──(client credentials + cert)──>  Entra ID token endpoint
     │
     └──(Bearer token)──> Microsoft Graph: /applications, /owners, /servicePrincipals, /appRoleAssignments
     │
     └──> reports/report.json + reports/report.html
```

## 1. Set up a test tenant

1. Create a free Azure account at azure.microsoft.com. It comes with its own Entra ID tenant, and you are its Global Administrator.
2. Install the Azure CLI and Python 3.10 or newer. Run `az login --allow-no-subscriptions` if you have no subscription yet.

## 2. Register the scanner app with a certificate

```bash
# Self-signed certificate valid for 180 days (never commit key.pem)
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 180 -nodes -subj "/CN=entra-hygiene-scanner"

APP_ID=$(az ad app create --display-name entra-hygiene-scanner --query appId -o tsv)
az ad app credential reset --id $APP_ID --cert @cert.pem --append
az ad sp create --id $APP_ID

# Microsoft Graph > Application.Read.All (application permission), then admin consent
az ad app permission add --id $APP_ID --api 00000003-0000-0000-c000-000000000000 \
  --api-permissions 9a5d68dd-52b0-4cc2-bd40-abcf44ac3a30=Role
az ad app permission admin-consent --id $APP_ID

az account show --query tenantId -o tsv   # your TENANT_ID
echo $APP_ID                              # your CLIENT_ID
```

Portal alternative: Entra admin center > App registrations > New registration > Certificates & secrets > upload `cert.pem` > API permissions > Microsoft Graph > Application permissions > `Application.Read.All` > Grant admin consent.

## 3. Seed risky test data (optional)

```bash
bash setup/seed_test_data.sh      # creates three deliberately risky test apps
bash setup/cleanup_test_data.sh   # removes them when you are done
```

## 4. Run

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env              # fill in TENANT_ID and CLIENT_ID

python scanner.py                 # live scan, 30-day window
python scanner.py --days 60
python scanner.py --sample        # offline demo with samples/tenant.json
pytest -q                         # unit tests for the analysis logic
```

PowerShell version (signs in interactively with read-only scope):

```powershell
Install-Module Microsoft.Graph.Applications -Scope CurrentUser
./Invoke-EntraHygieneScan.ps1 -Days 30
```

## Sample output

```
Expiring or expired credentials : 3
  [High] legacy-hr-connector - Secret 'old-secret' expires 2026-12-01 (-16 days)
  [High] payroll-sync - Secret 'prod-secret' expires 2026-12-22 (5 days)
  [Medium] reporting-bot - Certificate 'CN=reporting-bot' expires 2027-01-10 (24 days)
Apps with no owners             : 1
  [Medium] legacy-hr-connector
High-risk Graph permissions     : 2
  [High] legacy-hr-connector has Directory.ReadWrite.All
  [High] reporting-bot has Mail.Send
```

## Roadmap

- Run as an Azure Function on a timer with a **managed identity** (no certificate to manage).
- Expose the checks as tools on an **MCP server** so an AI agent can answer hygiene questions (Project 3).
- Add stale service principal detection from sign-in activity (needs `AuditLog.Read.All` and Entra ID P1).
