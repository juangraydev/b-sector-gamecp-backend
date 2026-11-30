# --- builder: compile source to bytecode so the final image ships no .py files ---
FROM python:3.12-slim AS builder

WORKDIR /src
COPY account.py authentication.py character.py character_data.py config.py dashboard.py database.py history_api.py main.py sessions.py two_factor_admin.py two_factor_store.py ./
# -b writes module.pyc next to module.py (not under __pycache__), so it stays
# directly importable once the .py source is removed below.
RUN python -m compileall -b -q . && rm -f *.py

# --- final image ---
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    SESSION_DB_PATH=/data/sessions.sqlite3

RUN mkdir /data

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --from=builder /src/*.pyc ./

EXPOSE 8080
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]
