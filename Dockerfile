FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -r blue && mkdir -p out && chown blue out
USER blue
CMD ["uvicorn", "blue.api:app", "--host", "0.0.0.0", "--port", "8411"]
