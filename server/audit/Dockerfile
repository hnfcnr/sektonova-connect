# SektoNovaConnect audit log + operator gate (D-027, D-029). Code is mounted read-only at /app by compose.
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --only-binary=:all: --require-hashes -r /tmp/requirements.txt && rm /tmp/requirements.txt
USER 65534:65534
