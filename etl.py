"""
End-to-End Zero-Cost Microsoft Sentinel & Security Incident Pipeline
Sources:
  1. Microsoft Security Incident Prediction (GUIDE_Test.csv, first 50,000 real alert rows)
  2. Automating Threat Response with Microsoft Sentinel course schemas (Entity Body & OAuth2 Token)
Outputs:
  - SQLite Star Schema Warehouse (data/warehouse/sentinel_secops.db)
  - BI JSON Mart + Playbook Dry-Run trace (src/data/sentinel_secops_mart.json)
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
import zipfile
from collections import Counter
from pathlib import Path

ZIP_PATH = Path(r"C:\Users\Ben_C\Downloads\archive.zip")
ROOT = Path(__file__).resolve().parent.parent
SLIM_CSV = ROOT / "data" / "raw" / "microsoft_guide_50k_slim.csv"
DB_PATH = ROOT / "data" / "warehouse" / "sentinel_secops.db"
MART_PATH = ROOT / "src" / "data" / "sentinel_secops_mart.json"

MAX_ROWS = 50_000

SLIM_COLS = [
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
]


def extract_slim_sample() -> Path:
    SLIM_CSV.parent.mkdir(parents=True, exist_ok=True)
    if SLIM_CSV.exists():
        return SLIM_CSV

    with zipfile.ZipFile(ZIP_PATH) as zf:
        with zf.open("GUIDE_Test.csv") as f_in, SLIM_CSV.open(
            "w", encoding="utf-8", newline=""
        ) as f_out:
            reader = csv.DictReader(io.TextIOWrapper(f_in, encoding="utf-8", errors="replace"))
            writer = csv.DictWriter(f_out, fieldnames=SLIM_COLS)
            writer.writeheader()
            for i, row in enumerate(reader):
                if i >= MAX_ROWS:
                    break
                writer.writerow({c: row.get(c, "") for c in SLIM_COLS})
    return SLIM_CSV


def validate_course_entity_schema(entity: dict) -> bool:
    """Validate against course file: playbook-action-parse-entity-body-json-operation-schema.txt"""
    required_top = {"id", "kind", "name", "properties", "type"}
    if not required_top.issubset(entity.keys()):
        return False
    props = entity.get("properties")
    return (
        isinstance(props, dict)
        and isinstance(props.get("aadUserId"), str)
        and isinstance(props.get("friendlyName"), str)
    )


def simulate_enrichment(account_id: str, device_id: str) -> dict:
    """
    Clearly labelled simulated enrichment (mock Tenable CVE & KnowBe4 training status)
    demonstrating cross-platform entity reconciliation without live paid SaaS keys.
    """
    acct_hash = int(hashlib.sha256((account_id or "0").encode()).hexdigest()[:6], 16)
    dev_hash = int(hashlib.sha256((device_id or "0").encode()).hexdigest()[:6], 16)
    return {
        "simulated": True,
        "tenable": {
            "assetId": f"asset-{device_id or 'unmapped'}",
            "criticalCves": dev_hash % 4,
            "highCves": 1 + (dev_hash % 6),
        },
        "knowbe4": {
            "phishPronePct": 8 + (acct_hash % 28),
            "overdueModules": acct_hash % 3,
        },
    }


def transform_and_load(csv_path: Path) -> dict:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    if DB_PATH.exists():
        DB_PATH.unlink()

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.executescript(
        """
        CREATE TABLE dim_incident (
            incident_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            incident_grade TEXT NOT NULL,
            primary_category TEXT NOT NULL,
            alert_count INTEGER NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL
        );

        CREATE TABLE dim_mitre_technique (
            technique_id TEXT NOT NULL,
            incident_grade TEXT NOT NULL,
            alert_count INTEGER NOT NULL,
            PRIMARY KEY (technique_id, incident_grade)
        );

        CREATE TABLE fact_security_alerts (
            row_id TEXT NOT NULL,
            incident_id TEXT NOT NULL REFERENCES dim_incident(incident_id),
            alert_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            day TEXT NOT NULL,
            category TEXT NOT NULL,
            incident_grade TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            evidence_role TEXT NOT NULL,
            device_id TEXT,
            account_object_id TEXT,
            ip_address TEXT
        );

        CREATE INDEX idx_alerts_grade_cat ON fact_security_alerts(incident_grade, category);
        CREATE INDEX idx_alerts_inc ON fact_security_alerts(incident_id);
        """
    )

    incidents: dict[str, dict] = {}
    mitre_counts: Counter[tuple[str, str]] = Counter()
    alerts_batch: list[tuple] = []
    playbook_candidates: list[dict] = []

    rows_read = 0
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows_read += 1
            inc_id = row["IncidentId"].strip()
            org_id = row["OrgId"].strip()
            ts = row["Timestamp"].strip()
            day = ts[:10] if len(ts) >= 10 else "unknown"
            cat = row["Category"].strip() or "Unknown"
            grade = row["IncidentGrade"].strip() or "Unknown"
            etype = row["EntityType"].strip() or "Unknown"
            role = row["EvidenceRole"].strip() or "Related"
            dev_id = row["DeviceId"].strip()
            acct_id = row["AccountObjectId"].strip()
            ip = row["IpAddress"].strip()

            alerts_batch.append(
                (
                    row["Id"].strip(),
                    inc_id,
                    row["AlertId"].strip(),
                    ts,
                    day,
                    cat,
                    grade,
                    etype,
                    role,
                    dev_id,
                    acct_id,
                    ip,
                )
            )

            if inc_id not in incidents:
                incidents[inc_id] = {
                    "org_id": org_id,
                    "grade": grade,
                    "cats": Counter([cat]),
                    "count": 1,
                    "first": ts,
                    "last": ts,
                }
            else:
                inc = incidents[inc_id]
                inc["cats"][cat] += 1
                inc["count"] += 1
                if ts < inc["first"]:
                    inc["first"] = ts
                if ts > inc["last"]:
                    inc["last"] = ts

            for tech in (row["MitreTechniques"] or "").split(";"):
                t = tech.strip()
                if t:
                    mitre_counts[(t, grade)] += 1

            # Capture CredentialAccess / InitialAccess TruePositive User entities for Course Playbook Dry-Run
            if (
                len(playbook_candidates) < 6
                and grade == "TruePositive"
                and cat in ("CredentialAccess", "InitialAccess")
                and etype == "User"
                and acct_id
            ):
                entity_payload = {
                    "id": f"/subscriptions/demo/resourceGroups/rg-secops/providers/Microsoft.SecurityInsights/entities/{acct_id}",
                    "kind": "Account",
                    "name": acct_id,
                    "properties": {
                        "aadUserId": f"aad-obj-{acct_id}",
                        "friendlyName": f"entra-user-{acct_id}",
                    },
                    "type": "Microsoft.SecurityInsights/Entities",
                }
                if validate_course_entity_schema(entity_payload):
                    playbook_candidates.append(
                        {
                            "incidentId": inc_id,
                            "category": cat,
                            "timestamp": ts,
                            "entity": entity_payload,
                            "graphPatch": {
                                "method": "PATCH",
                                "uri": f"https://graph.microsoft.com/v1.0/users/{entity_payload['properties']['aadUserId']}",
                                "body": {"accountEnabled": False},
                                "dryRunStatus": "204 No Content (Simulated)",
                            },
                            "enrichment": simulate_enrichment(acct_id, dev_id),
                        }
                    )

    cur.executemany(
        "INSERT INTO dim_incident VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            (
                inc_id,
                info["org_id"],
                info["grade"],
                info["cats"].most_common(1)[0][0],
                info["count"],
                info["first"],
                info["last"],
            )
            for inc_id, info in incidents.items()
        ],
    )
    cur.executemany(
        "INSERT INTO dim_mitre_technique VALUES (?, ?, ?)",
        [(t, g, c) for (t, g), c in mitre_counts.items()],
    )
    cur.executemany(
        "INSERT INTO fact_security_alerts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        alerts_batch,
    )

    cur.executescript(
        """
        CREATE VIEW vw_secops_by_category AS
        SELECT category, incident_grade, COUNT(*) AS alert_count
        FROM fact_security_alerts
        GROUP BY category, incident_grade
        ORDER BY alert_count DESC;

        CREATE VIEW vw_secops_by_entity AS
        SELECT entity_type, incident_grade, COUNT(*) AS alert_count
        FROM fact_security_alerts
        GROUP BY entity_type, incident_grade
        ORDER BY alert_count DESC;

        CREATE VIEW vw_secops_top_mitre AS
        SELECT technique_id, incident_grade, alert_count
        FROM dim_mitre_technique
        ORDER BY alert_count DESC;
        """
    )
    conn.commit()

    grades = ["All", "TruePositive", "BenignPositive", "FalsePositive"]
    by_grade_summary: dict[str, dict] = {}

    for g in grades:
        where_clause = "" if g == "All" else "WHERE incident_grade = ?"
        params = () if g == "All" else (g,)

        total_alerts = cur.execute(
            f"SELECT COUNT(*) FROM fact_security_alerts {where_clause}", params
        ).fetchone()[0]
        total_incidents = cur.execute(
            f"SELECT COUNT(DISTINCT incident_id) FROM fact_security_alerts {where_clause}",
            params,
        ).fetchone()[0]
        cats = [
            {"category": c, "count": n}
            for c, n in cur.execute(
                f"SELECT category, COUNT(*) AS n FROM fact_security_alerts {where_clause} GROUP BY category ORDER BY n DESC LIMIT 8",
                params,
            ).fetchall()
        ]
        entities = [
            {"entityType": e, "count": n}
            for e, n in cur.execute(
                f"SELECT entity_type, COUNT(*) AS n FROM fact_security_alerts {where_clause} GROUP BY entity_type ORDER BY n DESC LIMIT 7",
                params,
            ).fetchall()
        ]
        mitre = [
            {"technique": t, "count": n}
            for t, n in cur.execute(
                f"SELECT technique_id, SUM(alert_count) AS n FROM dim_mitre_technique {where_clause} GROUP BY technique_id ORDER BY n DESC LIMIT 8",
                params,
            ).fetchall()
        ]
        by_grade_summary[g] = {
            "alerts": total_alerts,
            "incidents": total_incidents,
            "topCategories": cats,
            "topEntities": entities,
            "topMitre": mitre,
        }

    conn.close()

    mart = {
        "metadata": {
            "source": "Microsoft Security Incident Prediction (GUIDE_Test.csv — 50,000 real alert rows)",
            "rowsProcessed": rows_read,
            "distinctIncidents": len(incidents),
            "truePositiveRatePct": round(
                (by_grade_summary["TruePositive"]["alerts"] / max(1, rows_read)) * 100, 1
            ),
            "falsePositiveRatePct": round(
                (by_grade_summary["FalsePositive"]["alerts"] / max(1, rows_read)) * 100, 1
            ),
            "playbookCandidatesFound": len(playbook_candidates),
            "sha256": hashlib.sha256(csv_path.read_bytes()).hexdigest()[:12],
        },
        "grades": grades,
        "byGrade": by_grade_summary,
        "playbookDryRunSamples": playbook_candidates,
    }
    MART_PATH.parent.mkdir(parents=True, exist_ok=True)
    MART_PATH.write_text(json.dumps(mart, indent=2), encoding="utf-8")
    return mart["metadata"]


if __name__ == "__main__":
    slim = extract_slim_sample()
    meta = transform_and_load(slim)
    print("Sentinel SecOps ETL complete:", json.dumps(meta, indent=2))
