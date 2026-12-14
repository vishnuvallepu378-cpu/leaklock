# Leak Lock
A Privacy-Preserving Framework for Cumulative Information Leakage Detection and Control in Repeated Query Systems.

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
