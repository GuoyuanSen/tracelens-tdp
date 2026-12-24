FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
RUN pip install --no-cache-dir --disable-pip-version-check waitress==3.0.2 \
    && mkdir -p /data /run/tracelens \
    && chown 10001:10001 /data /run/tracelens
COPY tracelens ./tracelens
USER 10001:10001
CMD ["python", "-m", "tracelens.team"]
