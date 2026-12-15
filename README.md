# Leak Lock
**Leak Lock: A Privacy-Preserving Framework for Cumulative Information Leakage Detection and Control in Repeated Query Systems**

Leak Lock addresses data privacy and information security challenges in repeated-query analytical systems using cryptographic techniques and privacy-preserving mechanisms.

## UN Sustainable Development Goals Alignment
- **SDG 16 — Peace, Justice, and Strong Institutions (Target 16.10):** Promotes the protection of sensitive information and fundamental freedoms while reducing the risk of unauthorized data disclosure through k-anonymity cohort verification, repeated-query differencing detection, and tamper-evident audit logging.
- **SDG 9 — Industry, Innovation, and Infrastructure:** Encourages innovation in secure, reliable digital infrastructure by integrating AES-256-GCM encrypted audit envelopes, SHA-256 hash chaining, scrypt credential hashing, and calibrated Laplace differential privacy.

## Evaluation Indicators
- **Leakage Detection Accuracy:** Cumulative tracking of SQL firewall blocks, small-cohort probes, repeat noise-averaging probes, and partition differencing attacks.
- **Reduction in Unauthorized Information Disclosure:** High-risk and policy-violating queries intercepted before releasing sensitive records.
- **Query Monitoring Efficiency:** Real-time firewall, similarity analysis, and differential privacy execution latency (`execution_ms`) tracked per query.
- **Effectiveness of Data Protection:** Continuous SHA-256 audit hash-chain integrity, AES-256-GCM log encryption, and strict atomic epsilon privacy budget enforcement.

## Python Backends (Flask & FastAPI Only)

Install Python backend dependencies:

```bash
python3 -m pip install -r requirements.txt
```

### Run with FastAPI
```bash
python3 -m uvicorn server_py.main:app --reload --host 0.0.0.0 --port 3000
# or DuckDB FastAPI module:
python3 -m uvicorn app:app --app-dir python_app --host 0.0.0.0 --port 3000
```

### Run with Flask
```bash
python3 -m flask --app python_app.flask_app:app run --host 0.0.0.0 --port 5000
```

## Frontend & Runtime Server

Build the Vite React frontend and start the production server:

```bash
npm run build
npm start
```
