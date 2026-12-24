#!/usr/bin/env python3
"""Entra ID identity hygiene scanner.

Finds risky non-human identities in a Microsoft Entra ID tenant:
  1. App registration secrets and certificates that are expired or expiring soon
  2. App registrations with no owners
  3. Service principals holding high-risk Microsoft Graph application permissions

Authenticates with the OAuth 2.0 client credentials flow using a certificate
(no client secret), and needs only the Application.Read.All application permission.

Usage:
  python scanner.py                 # scan the tenant configured in .env
  python scanner.py --days 60       # change the expiry window
  python scanner.py --sample        # run offline against samples/tenant.json
  AUTH_MODE=azcli python scanner.py # use the Azure CLI / GitHub OIDC sign-in
"""
import argparse
import datetime as dt
import html
import json
import os
import sys
import time
from pathlib import Path

GRAPH = "https://graph.microsoft.com/v1.0"
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"  # Microsoft Graph

# Application permissions that allow tenant-wide changes or data access.
HIGH_RISK_PERMISSIONS = {
    "RoleManagement.ReadWrite.Directory",
    "AppRoleAssignment.ReadWrite.All",
    "Application.ReadWrite.All",
    "Directory.ReadWrite.All",
    "User.ReadWrite.All",
    "Group.ReadWrite.All",
    "UserAuthenticationMethod.ReadWrite.All",
    "Policy.ReadWrite.ConditionalAccess",
    "Domain.ReadWrite.All",
    "Mail.ReadWrite",
    "Mail.Send",
    "Files.ReadWrite.All",
    "Sites.ReadWrite.All",
    "Sites.FullControl.All",
}

BASE_DIR = Path(__file__).resolve().parent


# --------------------------------------------------------------------------- #
# Configuration and authentication
# --------------------------------------------------------------------------- #
def load_env(path: Path) -> None:
    """Minimal .env loader so the project needs no extra dependency."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip())


def cert_thumbprint(cert_pem: bytes) -> str:
    """SHA-1 thumbprint of the certificate, as Entra ID expects it."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    cert = x509.load_pem_x509_certificate(cert_pem)
    return cert.fingerprint(hashes.SHA1()).hex().upper()


def get_token() -> str:
    """Get a Microsoft Graph token.

    AUTH_MODE=azcli : reuse the Azure CLI sign-in (in CI this is the OIDC /
                      workload identity federation login, so no secret exists).
    default         : client credentials flow with a certificate, via MSAL.
    """
    if os.environ.get("AUTH_MODE") == "azcli":
        import subprocess

        result = subprocess.run(
            ["az", "account", "get-access-token", "--resource-type", "ms-graph",
             "--query", "accessToken", "-o", "tsv"],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            sys.exit(f"Azure CLI token request failed: {result.stderr.strip()}")
        return result.stdout.strip()

    import msal

    tenant = os.environ["TENANT_ID"]
    client_id = os.environ["CLIENT_ID"]
    cert_pem = Path(os.environ.get("CERT_PATH", "cert.pem")).read_bytes()
    key_pem = Path(os.environ.get("KEY_PATH", "key.pem")).read_text()

    app = msal.ConfidentialClientApplication(
        client_id,
        authority=f"https://login.microsoftonline.com/{tenant}",
        client_credential={"private_key": key_pem, "thumbprint": cert_thumbprint(cert_pem)},
    )
    result = app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
    if "access_token" not in result:
        sys.exit(f"Token request failed: {result.get('error')}: {result.get('error_description')}")
    return result["access_token"]


# --------------------------------------------------------------------------- #
# Microsoft Graph data collection
# --------------------------------------------------------------------------- #
class Graph:
    def __init__(self, token: str):
        import requests

        self.session = requests.Session()
        self.session.headers.update({"Authorization": f"Bearer {token}"})

    def get_all(self, url: str) -> list:
        """GET with paging (@odata.nextLink) and throttling (HTTP 429) handling."""
        items = []
        while url:
            resp = self.session.get(url, timeout=30)
            if resp.status_code == 429:
                time.sleep(int(resp.headers.get("Retry-After", "5")))
                continue
            resp.raise_for_status()
            body = resp.json()
            items.extend(body.get("value", []))
            url = body.get("@odata.nextLink")
        return items


def collect_tenant(graph: Graph) -> dict:
    """Pull everything the analysis needs into one plain dictionary."""
    apps = graph.get_all(
        f"{GRAPH}/applications?$select=id,appId,displayName,passwordCredentials,keyCredentials"
    )
    for app in apps:
        app["owners"] = [o["id"] for o in graph.get_all(f"{GRAPH}/applications/{app['id']}/owners?$select=id")]

    graph_sp = graph.get_all(
        f"{GRAPH}/servicePrincipals?$filter=appId eq '{GRAPH_APP_ID}'&$select=id,appRoles"
    )[0]
    sps = graph.get_all(
        f"{GRAPH}/servicePrincipals?$filter=servicePrincipalType eq 'Application'"
        "&$select=id,appId,displayName,appOwnerOrganizationId"
    )
    for sp in sps:
        sp["appRoleAssignments"] = graph.get_all(
            f"{GRAPH}/servicePrincipals/{sp['id']}/appRoleAssignments?$select=resourceId,appRoleId"
        )
    return {"applications": apps, "servicePrincipals": sps, "graphServicePrincipal": graph_sp}


# --------------------------------------------------------------------------- #
# Analysis (pure functions, no network, so they are easy to test)
# --------------------------------------------------------------------------- #
def parse_time(value: str) -> dt.datetime:
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def expiring_credentials(apps: list, now: dt.datetime, days: int) -> list:
    findings = []
    for app in apps:
        creds = [("Secret", c) for c in app.get("passwordCredentials", [])]
        creds += [("Certificate", c) for c in app.get("keyCredentials", [])]
        for kind, cred in creds:
            end = parse_time(cred["endDateTime"])
            days_left = (end - now).days
            if days_left <= days:
                findings.append({
                    "app": app["displayName"],
                    "appId": app["appId"],
                    "type": kind,
                    "name": cred.get("displayName") or "(unnamed)",
                    "expires": end.date().isoformat(),
                    "daysLeft": days_left,
                    "severity": "High" if days_left < 0 or days_left <= 7 else "Medium",
                })
    return sorted(findings, key=lambda f: f["daysLeft"])


def ownerless_apps(apps: list) -> list:
    return [
        {"app": a["displayName"], "appId": a["appId"], "severity": "Medium"}
        for a in apps
        if not a.get("owners")
    ]


def high_risk_permissions(sps: list, graph_sp: dict) -> list:
    role_names = {r["id"]: r["value"] for r in graph_sp.get("appRoles", [])}
    findings = []
    for sp in sps:
        for assignment in sp.get("appRoleAssignments", []):
            if assignment["resourceId"] != graph_sp["id"]:
                continue
            perm = role_names.get(assignment["appRoleId"], assignment["appRoleId"])
            if perm in HIGH_RISK_PERMISSIONS:
                findings.append({
                    "servicePrincipal": sp["displayName"],
                    "appId": sp["appId"],
                    "permission": perm,
                    "severity": "High",
                })
    return findings


def analyse(tenant: dict, days: int, now=None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    return {
        "generatedAt": now.isoformat(timespec="seconds"),
        "windowDays": days,
        "expiringCredentials": expiring_credentials(tenant["applications"], now, days),
        "ownerlessApps": ownerless_apps(tenant["applications"]),
        "highRiskPermissions": high_risk_permissions(
            tenant["servicePrincipals"], tenant["graphServicePrincipal"]
        ),
    }


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
def html_table(title: str, rows: list) -> str:
    if not rows:
        return f"<h2>{html.escape(title)}</h2><p>No findings.</p>"
    cols = list(rows[0].keys())
    head = "".join(f"<th>{html.escape(c)}</th>" for c in cols)
    body = "".join(
        "<tr>" + "".join(f"<td>{html.escape(str(r[c]))}</td>" for c in cols) + "</tr>" for r in rows
    )
    return f"<h2>{html.escape(title)} ({len(rows)})</h2><table><tr>{head}</tr>{body}</table>"


def write_reports(report: dict, out_dir: Path) -> None:
    out_dir.mkdir(exist_ok=True)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2))
    page = f"""<!doctype html><meta charset="utf-8"><title>Entra hygiene report</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:24px}}table{{border-collapse:collapse;margin-bottom:24px}}
th,td{{border:1px solid #ccc;padding:6px 10px;text-align:left}}th{{background:#1F4E79;color:#fff}}</style>
<h1>Entra ID identity hygiene report</h1>
<p>Generated {report['generatedAt']} | credential window: {report['windowDays']} days</p>
{html_table('Expiring or expired credentials', report['expiringCredentials'])}
{html_table('App registrations with no owners', report['ownerlessApps'])}
{html_table('High-risk Graph application permissions', report['highRiskPermissions'])}"""
    (out_dir / "report.html").write_text(page)


def print_summary(report: dict) -> int:
    counts = {k: len(report[k]) for k in ("expiringCredentials", "ownerlessApps", "highRiskPermissions")}
    print(f"Expiring or expired credentials : {counts['expiringCredentials']}")
    for f in report["expiringCredentials"]:
        print(f"  [{f['severity']}] {f['app']} - {f['type']} '{f['name']}' expires {f['expires']} ({f['daysLeft']} days)")
    print(f"Apps with no owners             : {counts['ownerlessApps']}")
    for f in report["ownerlessApps"]:
        print(f"  [{f['severity']}] {f['app']}")
    print(f"High-risk Graph permissions     : {counts['highRiskPermissions']}")
    for f in report["highRiskPermissions"]:
        print(f"  [{f['severity']}] {f['servicePrincipal']} has {f['permission']}")
    return sum(counts.values())


def main() -> None:
    parser = argparse.ArgumentParser(description="Entra ID identity hygiene scanner")
    parser.add_argument("--days", type=int, default=30, help="expiry window in days (default 30)")
    parser.add_argument("--sample", action="store_true", help="run offline against samples/tenant.json")
    parser.add_argument("--out", default=str(BASE_DIR / "reports"), help="report folder")
    args = parser.parse_args()

    if args.sample:
        tenant = json.loads((BASE_DIR / "samples" / "tenant.json").read_text())
        now = parse_time(tenant.get("sampleNow", "2026-12-17T00:00:00Z"))
    else:
        load_env(BASE_DIR / ".env")
        tenant = collect_tenant(Graph(get_token()))
        now = None

    report = analyse(tenant, args.days, now)
    write_reports(report, Path(args.out))
    total = print_summary(report)
    print(f"\nReports written to {args.out}/report.json and report.html")
    sys.exit(1 if total else 0)  # non-zero exit lets a pipeline fail on findings


if __name__ == "__main__":
    main()
