import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from etl import simulate_enrichment, transform_and_load, validate_course_entity_schema


def test_validate_course_entity_schema_accepts_valid_entity():
    valid = {
        "id": "/subscriptions/demo/entities/123",
        "kind": "Account",
        "name": "123",
        "properties": {"aadUserId": "aad-obj-123", "friendlyName": "entra-user-123"},
        "type": "Microsoft.SecurityInsights/Entities",
    }
    assert validate_course_entity_schema(valid) is True


def test_validate_course_entity_schema_rejects_missing_aad_user_id():
    invalid = {
        "id": "123",
        "kind": "Account",
        "name": "123",
        "properties": {"friendlyName": "entra-user-123"},
        "type": "Microsoft.SecurityInsights/Entities",
    }
    assert validate_course_entity_schema(invalid) is False


def test_simulate_enrichment_is_deterministic_and_labelled():
    e1 = simulate_enrichment("acct-42", "dev-9")
    e2 = simulate_enrichment("acct-42", "dev-9")
    assert e1 == e2
    assert e1["simulated"] is True
    assert "criticalCves" in e1["tenable"]
    assert "phishPronePct" in e1["knowbe4"]


def test_transform_and_load_builds_star_schema_and_playbook_dry_run(tmp_path, monkeypatch):
    sample_csv = tmp_path / "sample.csv"
    with sample_csv.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "Id",
                "OrgId",
                "IncidentId",
                "AlertId",
                "Timestamp",
                "Category",
                "MitreTechniques",
                "IncidentGrade",
                "EntityType",
                "EvidenceRole",
                "DeviceId",
                "AccountObjectId",
                "IpAddress",
            ],
        )
        writer.writeheader()
        writer.writerow(
            {
                "Id": "1",
                "OrgId": "10",
                "IncidentId": "9001",
                "AlertId": "501",
                "Timestamp": "2024-06-04T10:00:00Z",
                "Category": "CredentialAccess",
                "MitreTechniques": "T1110;T1078",
                "IncidentGrade": "TruePositive",
                "EntityType": "User",
                "EvidenceRole": "Impacted",
                "DeviceId": "dev-77",
                "AccountObjectId": "acct-88",
                "IpAddress": "203.0.113.5",
            }
        )
        writer.writerow(
            {
                "Id": "2",
                "OrgId": "10",
                "IncidentId": "9002",
                "AlertId": "502",
                "Timestamp": "2024-06-04T11:00:00Z",
                "Category": "InitialAccess",
                "MitreTechniques": "T1566",
                "IncidentGrade": "FalsePositive",
                "EntityType": "Ip",
                "EvidenceRole": "Related",
                "DeviceId": "",
                "AccountObjectId": "",
                "IpAddress": "198.51.100.9",
            }
        )

    import etl

    monkeypatch.setattr(etl, "DB_PATH", tmp_path / "test_secops.db")
    monkeypatch.setattr(etl, "MART_PATH", tmp_path / "test_mart.json")

    meta = transform_and_load(sample_csv)
    assert meta["rowsProcessed"] == 2
    assert meta["distinctIncidents"] == 2
    assert meta["playbookCandidatesFound"] == 1
