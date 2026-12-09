# Microsoft Sentinel & Security Incident Integration (Zero-Cost Pipeline)

End-to-end cyber security data engineering and playbook simulation project built at **zero Azure cost**, combining:

- **50,000 real Microsoft security alert rows** from Microsoft’s [Security Incident Prediction (GUIDE)](https://www.kaggle.com/datasets/Microsoft/microsoft-security-incident-prediction) dataset
- **Microsoft Sentinel Playbook & Graph API JSON schemas** (`schemas/`, `postman/`)
- **Exportable Azure Logic App (`logic_app/workflow.json`)** and **n8n (`n8n/sentinel_enrichment_workflow.json`)** workflow definitions
- **Python ETL + SQLite Star Schema Warehouse** (`dim_incident`, `dim_mitre_technique`, `fact_security_alerts` + analytical SQL views)
- **Playbook Dry-Run & Simulated Enrichment:** Filters `CredentialAccess` / `InitialAccess` `TruePositive` `User` entities, validates them against the Sentinel Entity JSON schema, simulates `PATCH https://graph.microsoft.com/v1.0/users/{aadUserId}` (`accountEnabled: false`), and enriches with a clearly labelled mock **Tenable / KnowBe4** lookup.

## Run Tests Locally

```bash
pip install pytest
python -m pytest tests/ -v
```
