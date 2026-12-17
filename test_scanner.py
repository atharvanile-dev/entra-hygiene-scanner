import datetime as dt
import json
from pathlib import Path

import scanner

TENANT = json.loads((Path(__file__).parent / "samples" / "tenant.json").read_text())
NOW = dt.datetime(2026, 12, 17, tzinfo=dt.timezone.utc)


def test_expiring_includes_expired_and_soon():
    found = scanner.expiring_credentials(TENANT["applications"], NOW, 30)
    names = [(f["app"], f["daysLeft"]) for f in found]
    assert ("legacy-hr-connector", -16) in names
    assert ("payroll-sync", 5) in names
    assert ("reporting-bot", 24) in names
    assert all(f["app"] != "entra-hygiene-scanner" for f in found)


def test_ownerless():
    assert [f["app"] for f in scanner.ownerless_apps(TENANT["applications"])] == ["legacy-hr-connector"]


def test_high_risk_permissions_ignores_read_only():
    found = scanner.high_risk_permissions(TENANT["servicePrincipals"], TENANT["graphServicePrincipal"])
    assert {(f["servicePrincipal"], f["permission"]) for f in found} == {
        ("legacy-hr-connector", "Directory.ReadWrite.All"),
        ("reporting-bot", "Mail.Send"),
    }
