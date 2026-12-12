FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt
RUN useradd --system --create-home appuser
COPY --chown=appuser:appuser backend/ backend/
COPY frontend/ frontend/
USER appuser
ENV PORT=8000
EXPOSE 8000
CMD ["sh", "-c", ": \"${SUPABASE_URL:?Set SUPABASE_URL}\" \"${SUPABASE_PUBLISHABLE_KEY:?Set SUPABASE_PUBLISHABLE_KEY}\" \"${SUPABASE_SECRET_KEY:?Set SUPABASE_SECRET_KEY}\" && exec python -m uvicorn backend.main:app --host 0.0.0.0 --port \"$PORT\""]
