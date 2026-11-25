# Vernal backend — Phase 1A starter

This is a security-focused FastAPI starter. It **does not** yet provide authentication, database access, encrypted storage, monitoring, or production-grade security. Do not connect real user accounts or secrets yet.

## Run on Windows (Command Prompt)

Open Command Prompt at the project root (`vernal`) and run:

```bat
cd backend
py -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000/api/health`. You should see `{"status":"ok"}`.

## Run initial tests

In a second Command Prompt with the backend virtual environment activated:

```bat
python -m pytest -q
```

## Security status

- Basic HTTP response headers: present; **not yet fully validated across deployment/proxy paths**.
- Environment template: present; real secrets must be kept out of Git.
- Other instructor requirements: not implemented yet.

## Git precautions

Do not stage or commit `backend/.venv/`, `backend/.env`, API keys, database passwords, encryption keys, or real logs. Coordinate ignore rules with your GitHub workflow before committing.
