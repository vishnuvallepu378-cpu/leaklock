# leaklock
A Privacy-Preserving Framework for Cumulative Information Leakage Detection and Control in Repeated Query Systems

## Python server

Install the backend dependencies:

```bash
python -m pip install -r requirements.txt
```

Run the FastAPI server:

```bash
python -m uvicorn server_py.main:app --reload --host 0.0.0.0 --port 3000
```

Build and serve the React frontend with the Python API:

```bash
npm run build
npm start
```
