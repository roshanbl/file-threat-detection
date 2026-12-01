FROM python:3.12-slim

WORKDIR /app
RUN addgroup --system pixelguard && adduser --system --ingroup pixelguard pixelguard

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY yara_rules ./yara_rules

RUN mkdir -p /app/data/tmp_uploads && chown -R pixelguard:pixelguard /app
USER pixelguard

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
