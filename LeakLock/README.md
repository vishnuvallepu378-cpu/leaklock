# LeakLock — Multi-Branch FastAPI + MySQL Reference Implementation

**LeakLock – A Privacy-Preserving Framework for Cumulative Information Leakage Detection and Control in Repeated Query Systems**

Aligns with **UN SDG 16 (Target 16.10)** (protecting sensitive information and reducing unauthorized disclosure) and **UN SDG 9** (secure digital infrastructure built with cryptographic safeguards).

## Architecture

- **Master Database (`leaklock_master`)**: Stores `roles`, `branches`, `users`, `privacy_budgets`, `branch_datasets`, `query_logs`, `leakage_alerts`, and SHA-256 hash-chained `audit_logs`.
- **Per-Branch Isolated MySQL Databases (`leaklock_branch_<id>`)**: Each branch receives its own physical MySQL database, dedicated scoped database account, and Fernet-encrypted credentials managed solely by the backend provisioning service.
- **Query Firewall & Leakage Monitor**:
  - Allows only parameterized single-aggregate `SELECT (COUNT|SUM|AVG|MIN|MAX)` queries against approved branch tables.
  - Enforces minimum cohort $k \ge 5$, detects subset/partition differencing, blocks repeated variance-reduction probes, and tracks a heuristic cumulative exposure index ($0\text{–}100$) against each branch's configurable threshold.
  - Perturbs permitted aggregate results using the **Laplace Differential Privacy mechanism** with branch-isolated sequential composition ($\varepsilon$).

## Quick Start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
mysql -u root -p < mysql_schema.sql
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```
