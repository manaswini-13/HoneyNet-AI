FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
EXPOSE 2222 8501

CMD ["python", "-m", "decoy.ssh_server", "--port", "2222"]
