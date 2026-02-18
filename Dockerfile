FROM python:3.12-slim

# Security: run as non-root
RUN useradd -m -u 1000 app
WORKDIR /home/app

# Layer-cache dependencies separately from code
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# App source
COPY --chown=app:app . .

# Data directory (SQLite lives here, mounted as a volume)
RUN mkdir -p data && chown app:app data

USER app
EXPOSE 5000

# Use waitress instead of Flask dev server for proper concurrent SSE support
CMD ["python", "-m", "waitress", "--host=0.0.0.0", "--port=5000", "app:app"]
