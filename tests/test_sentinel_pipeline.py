import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from etl import (
    PLACEHOLDER_DEVICE_ID,
    simulate_enrichment,
    transform_and_load,
    validate_sentinel_entity_schema,
)


def test_validate_sentinel_entity_schema_accepts_valid_entity():
    valid = {
        "id": "/subscriptions/demo/entities/123",
        "kind": "Account",
        "name": "123",
        "properties": {"aadUserId": "aad-obj-123", "friendlyName": "entra-user-123"},
        "type": "Microsoft.SecurityInsights/Entities",
    }
    assert validate_sentinel_entity_schema(valid) is True


def test_validate_sentinel_entity_schema_rejects_missing_aad_user_id():
    invalid = {
        "id": "123",
        "kind": "Account",
        "name": "123",
        "properties": {"friendlyName": "entra-user-123"},
        "type": "Microsoft.SecurityInsights/Entities",
    }
    assert validate_sentinel_entity_schema(invalid) is False


def test_simulate_enrichment_excludes_placeholder_device_id():
    unmapped = simulate_enrichment("acct-42", PLACEHOLDER_DEVICE_ID)
    assert unmapped["tenable"]["deviceLinked"] is False
    assert unmapped["tenable"]["criticalCves"] is None

    mapped = simulate_enrichment("acct-42", "41240")
    assert mapped["tenable"]["deviceLinked"] is True
    assert mapped["tenable"]["assetId"] == "asset-41240"
    assert isinstance(mapped["tenable"]["criticalCves"], int)


def test_transform_and_load_is_idempotent_and_reconciles_device_by_incident(tmp_path):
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
        # User alert with placeholder DeviceId 98799 on Incident 9001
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
                "DeviceId": PLACEHOLDER_DEVICE_ID,
                "AccountObjectId": "acct-88",
                "IpAddress": "203.0.113.5",
            }
        )
        # Machine alert on the SAME Incident 9001 with real DeviceId 41240
        writer.writerow(
            {
                "Id": "2",
                "OrgId": "10",
                "IncidentId": "9001",
                "AlertId": "502",
                "Timestamp": "2024-06-04T10:05:00Z",
                "Category": "CredentialAccess",
                "MitreTechniques": "T1078",
                "IncidentGrade": "TruePositive",
                "EntityType": "Machine",
                "EvidenceRole": "Impacted",
                "DeviceId": "41240",
                "AccountObjectId": "",
                "IpAddress": "",
            }
        )

    db_file = tmp_path / "test_secops.db"
    mart_file = tmp_path / "test_mart.json"

    meta1 = transform_and_load(sample_csv, db_path=db_file, mart_path=mart_file)
    # Re-run to verify idempotent UPSERT (zero duplicates)
    meta2 = transform_and_load(sample_csv, db_path=db_file, mart_path=mart_file)

    assert meta1["rowsProcessed"] == 2
    assert meta2["distinctIncidents"] == 1

    mart_data = json.loads(mart_file.read_text(encoding="utf-8"))
    assert mart_data["byGrade"]["All"]["alerts"] == 2
    assert mart_data["playbookDryRunSamples"][0]["enrichment"]["tenable"]["assetId"] == "asset-41240"
