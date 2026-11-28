# AirGap submission image. The scorer runs:
#   docker run <image> sanitize --in /in --out /out --map /map/mapping.json
#   docker run <image> restore  --in /in --out /out --map /map/mapping.json
# Only dependency: PyYAML (pinned). No key, no benchmark data, no dev tools in the image.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY airgap /app/airgap
RUN python -m compileall -q /app/airgap

ENTRYPOINT ["python", "-m", "airgap"]
