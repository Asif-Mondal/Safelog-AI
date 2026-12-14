FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY safelog ./safelog
ENTRYPOINT ["python", "-m", "safelog"]
CMD ["demo", "--dry-run"]
