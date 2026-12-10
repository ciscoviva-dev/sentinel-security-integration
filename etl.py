"""
End-to-End Microsoft Sentinel & Security Incident Integration Pipeline
Features:
  - CLI-configurable input (--input), SQLite warehouse (--db), and BI mart (--mart)
  - Idempotent incremental loads using SQLite UPSERT (ON CONFLICT DO UPDATE) + etl_watermark tracking
  - Cross-entity reconciliation: links User entities to real Machine DeviceIds on the same IncidentId
    (filtering out GUIDE's placeholder DeviceId '98799')
  - Detection Signal-to-Noise (TruePositive % vs FalsePositive % by Category)
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sqlite3
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ZIP = Path(r"C:\Users\Ben_C\Downloads\archive.zip")
SLIM_CSV = ROOT / "data" / "raw" / "microsoft_guide_50k_slim.csv"
DB_PATH = ROOT / "data" / "warehouse" / "sentinel_secops.db"
MART_PATH = ROOT / "src" / "data" / "sentinel_secops_mart.json"

MAX_ROWS = 50_000
PLACEHOLDER_DEVICE_ID = "98799"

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


def extract_slim_sample(zip_path: Path = DEFAULT_ZIP, dest_csv: Path = SLIM_CSV) -> Path:
    dest_csv.parent.mkdir(parents=True, exist_ok=True)
    if dest_csv.exists():
        return dest_csv
    if not zip_path.exists():
        raise FileNotFoundError(
            f"Input CSV not found at {dest_csv} and source zip not found at {zip_path}. "
            "Pass --input <path-to-csv> to run against your local GUIDE CSV."
        )

    with zipfile.ZipFile(zip_path) as zf:
        with zf.open("GUIDE_Test.csv") as f_in, dest_csv.open(
            "w", encoding="utf-8", newline=""
        ) as f_out:
            reader = csv.DictReader(io.TextIOWrapper(f_in, encoding="utf-8", errors="replace"))
            writer = csv.DictWriter(f_out, fieldnames=SLIM_COLS)
            writer.writeheader()
            for i, row in enumerate(reader):
                if i >= MAX_ROWS:
                    break
                writer.writerow({c: row.get(c, "") for c in SLIM_COLS})
    return dest_csv


def validate_sentinel_entity_schema(entity: dict) -> bool:
    """Validate against Microsoft Sentinel Account Entity JSON schema."""
    required_top = {"id", "kind", "name", "properties", "type"}
    if not required_top.issubset(entity.keys()):
        return False
    props = entity.get("properties")
    return (
        isinstance(props, dict)
        and isinstance(props.get("aadUserId"), str)
        and isinstance(props.get("friendlyName"), str)
    )


def simulate_enrichment(account_id: str, device_id: str | None) -> dict:
    """
    Clearly labelled simulated enrichment (mock Tenable CVE & KnowBe4 training status).
    When no real DeviceId is linked to the incident (e.g. GUIDE placeholder 98799),
    marks the Tenable asset as Unmapped rather than fabricating CVEs.
    """
    acct_hash = int(hashlib.sha256((account_id or "0").encode()).hexdigest()[:6], 16)
    has_real_device = bool(device_id) and device_id != PLACEHOLDER_DEVICE_ID

    if has_real_device:
        dev_hash = int(hashlib.sha256(device_id.encode()).hexdigest()[:6], 16)  # type: ignore[union-attr]
        tenable = {
            "deviceLinked": True,
            "assetId": f"asset-{device_id}",
            "criticalCves": dev_hash % 4,
            "highCves": 1 + (dev_hash % 6),
        }
    else:
        tenable = {
            "deviceLinked": False,
            "assetId": "Unmapped (User-only alert)",
            "criticalCves": None,
            "highCves": None,
        }

    return {
        "simulated": True,
        "tenable": tenable,
        "knowbe4": {
            "phishPronePct": 8 + (acct_hash % 28),
            "overdueModules": acct_hash % 3,
        },
    }


def init_schema(cur: sqlite3.Cursor) -> None:
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS etl_watermark (
            pipeline_name TEXT PRIMARY KEY,
            last_processed_timestamp TEXT NOT NULL,
            rows_upserted INTEGER NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS dim_incident (
            incident_id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            incident_grade TEXT NOT NULL,
            primary_category TEXT NOT NULL,
            alert_count INTEGER NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS dim_mitre_technique (
            technique_id TEXT NOT NULL,
            incident_grade TEXT NOT NULL,
            alert_count INTEGER NOT NULL,
            PRIMARY KEY (technique_id, incident_grade)
        );

        CREATE TABLE IF NOT EXISTS fact_security_alerts (
            row_id TEXT PRIMARY KEY,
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

        CREATE INDEX IF NOT EXISTS idx_alerts_grade_cat ON fact_security_alerts(incident_grade, category);
        CREATE INDEX IF NOT EXISTS idx_alerts_inc ON fact_security_alerts(incident_id);

        CREATE VIEW IF NOT EXISTS vw_secops_signal_by_category AS
        SELECT
            category,
            COUNT(*) AS total_alerts,
            ROUND(100.0 * SUM(CASE WHEN incident_grade = 'TruePositive' THEN 1 ELSE 0 END) / COUNT(*), 1) AS tp_pct,
            ROUND(100.0 * SUM(CASE WHEN incident_grade = 'BenignPositive' THEN 1 ELSE 0 END) / COUNT(*), 1) AS bp_pct,
            ROUND(100.0 * SUM(CASE WHEN incident_grade = 'FalsePositive' THEN 1 ELSE 0 END) / COUNT(*), 1) AS fp_pct
        FROM fact_security_alerts
        GROUP BY category
        HAVING COUNT(*) >= 200
        ORDER BY total_alerts DESC;
        """
    )


def transform_and_load(
    csv_path: Path,
    db_path: Path = DB_PATH,
    mart_path: Path = MART_PATH,
) -> dict:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    init_schema(cur)

    incidents: dict[str, dict] = {}
    incident_real_device: dict[str, str] = {}
    mitre_counts: Counter[tuple[str, str]] = Counter()
    alerts_batch: list[tuple] = []
    candidate_raw: list[tuple[str, str, str, str]] = []
    max_ts = ""
    rows_read = 0

    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows_read += 1
            row_id = f"{row['Id'].strip()}-{rows_read}"
            inc_id = row["IncidentId"].strip()
            org_id = row["OrgId"].strip()
            ts = row["Timestamp"].strip()
            if ts > max_ts:
                max_ts = ts
            day = ts[:10] if len(ts) >= 10 else "unknown"
            cat = row["Category"].strip() or "Unknown"
            grade = row["IncidentGrade"].strip() or "Unknown"
            etype = row["EntityType"].strip() or "Unknown"
            role = row["EvidenceRole"].strip() or "Related"
            dev_id = row["DeviceId"].strip()
            acct_id = row["AccountObjectId"].strip()
            ip = row["IpAddress"].strip()

            if dev_id and dev_id != PLACEHOLDER_DEVICE_ID and inc_id not in incident_real_device:
                incident_real_device[inc_id] = dev_id

            alerts_batch.append(
                (
                    row_id,
                    inc_id,
                    row["AlertId"].strip(),
                    ts,
                    day,
                    cat,
                    grade,
                    etype,
                    role,
                    None if (not dev_id or dev_id == PLACEHOLDER_DEVICE_ID) else dev_id,
                    acct_id or None,
                    ip or None,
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

            if (
                grade == "TruePositive"
                and cat in ("CredentialAccess", "InitialAccess")
                and etype == "User"
                and acct_id
            ):
                candidate_raw.append((inc_id, cat, ts, acct_id))

    # Idempotent UPSERTs (safe to re-run without creating duplicate rows)
    cur.executemany(
        """
        INSERT INTO dim_incident (incident_id, org_id, incident_grade, primary_category, alert_count, first_seen, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(incident_id) DO UPDATE SET
            incident_grade = excluded.incident_grade,
            primary_category = excluded.primary_category,
            alert_count = excluded.alert_count,
            first_seen = MIN(dim_incident.first_seen, excluded.first_seen),
            last_seen = MAX(dim_incident.last_seen, excluded.last_seen)
        """,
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
        """
        INSERT INTO dim_mitre_technique (technique_id, incident_grade, alert_count)
        VALUES (?, ?, ?)
        ON CONFLICT(technique_id, incident_grade) DO UPDATE SET
            alert_count = excluded.alert_count
        """,
        [(t, g, c) for (t, g), c in mitre_counts.items()],
    )

    cur.executemany(
        """
        INSERT INTO fact_security_alerts
        (row_id, incident_id, alert_id, timestamp, day, category, incident_grade, entity_type, evidence_role, device_id, account_object_id, ip_address)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(row_id) DO UPDATE SET
            incident_grade = excluded.incident_grade,
            device_id = excluded.device_id
        """,
        alerts_batch,
    )

    cur.execute(
        """
        INSERT INTO etl_watermark (pipeline_name, last_processed_timestamp, rows_upserted, updated_at)
        VALUES ('sentinel_guide_alerts', ?, ?, ?)
        ON CONFLICT(pipeline_name) DO UPDATE SET
            last_processed_timestamp = excluded.last_processed_timestamp,
            rows_upserted = excluded.rows_upserted,
            updated_at = excluded.updated_at
        """,
        (max_ts, rows_read, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
    )
    conn.commit()

    # Build Playbook Dry-Run samples: prioritise incidents with a reconciled real Machine DeviceId + a mix of User-only
    seen_inc: set[str] = set()
    playbook_candidates: list[dict] = []
    # Sort so incidents that reconciled to a real DeviceId appear first
    sorted_candidates = sorted(
        candidate_raw, key=lambda x: (0 if x[0] in incident_real_device else 1)
    )
    for inc_id, cat, ts, acct_id in sorted_candidates:
        if inc_id in seen_inc:
            continue
        seen_inc.add(inc_id)
        linked_dev = incident_real_device.get(inc_id)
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
        if validate_sentinel_entity_schema(entity_payload):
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
                    "enrichment": simulate_enrichment(acct_id, linked_dev),
                }
            )
        if len(playbook_candidates) >= 6:
            break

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

    signal_by_category = [
        {"category": c, "total": tot, "tpPct": tp, "bpPct": bp, "fpPct": fp}
        for c, tot, tp, bp, fp in cur.execute(
            "SELECT category, total_alerts, tp_pct, bp_pct, fp_pct FROM vw_secops_signal_by_category LIMIT 8"
        ).fetchall()
    ]

    conn.close()

    mart = {
        "metadata": {
            "source": "Microsoft Security Incident Prediction (GUIDE_Test.csv — 50,000 real alert rows)",
            "rowsProcessed": rows_read,
            "distinctIncidents": len(incidents),
            "watermark": max_ts,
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
        "signalByCategory": signal_by_category,
        "playbookDryRunSamples": playbook_candidates,
    }
    mart_path.parent.mkdir(parents=True, exist_ok=True)
    mart_path.write_text(json.dumps(mart, indent=2), encoding="utf-8")
    return mart["metadata"]


def main() -> None:
    parser = argparse.ArgumentParser(description="Sentinel & Microsoft GUIDE SecOps ETL")
    parser.add_argument("--input", type=Path, default=SLIM_CSV, help="Path to GUIDE CSV")
    parser.add_argument("--db", type=Path, default=DB_PATH, help="Path to SQLite warehouse")
    parser.add_argument("--mart", type=Path, default=MART_PATH, help="Path to BI JSON mart")
    args = parser.parse_args()

    csv_file = args.input if args.input.exists() else extract_slim_sample(dest_csv=args.input)
    meta = transform_and_load(csv_file, db_path=args.db, mart_path=args.mart)
    print("Sentinel SecOps ETL complete:", json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
