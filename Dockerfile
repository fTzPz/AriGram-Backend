FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --system --uid 10001 arigram && mkdir /data && chown arigram /data
COPY arigram arigram
USER arigram
ENV ARIGRAM_DB=/data/arigram.sqlite3
EXPOSE 8000
CMD ["uvicorn", "arigram.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
