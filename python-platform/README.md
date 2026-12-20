# SentinelAI — Python + FastAPI Backend

Complete Python backend implementing **FastAPI**, **Pandas**, **NumPy**, **Scikit-learn**, **XGBoost**, **Isolation Forest**, **PostgreSQL (SQLAlchemy)**, **JWT / OAuth2**, **Firebase Google ID token verification**, **Ollama**, **Docker Compose**, **Pytest**, and **Postman**.

## Run with Docker Compose

```bash
cd python-platform
export POSTGRES_PASSWORD="your-strong-password"
export JWT_SECRET_KEY="$(openssl rand -hex 32)"
# Optional: set FIREBASE_PROJECT_ID to accept Google Sign-In tokens from the React frontend
docker compose up --build
```

Pull your local Ollama model once:

```bash
docker exec -it sentinelai-ollama ollama pull llama3.1:8b
```

## Run Locally Without Docker

```bash
cd python-platform/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export DATABASE_URL="postgresql+psycopg://sentinel:your-password@localhost:5432/sentinelai"
export JWT_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

## Connect the React Frontend

Set `FASTAPI_BACKEND_URL=http://localhost:8000` in the project root `.env` and start the frontend with `npm run dev`. All `/api/*` requests will proxy straight to FastAPI.

## Run Pytest

```bash
cd python-platform/backend
pytest -v
```
