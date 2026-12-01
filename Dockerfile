# Small runtime image for attack-triage.
# Build:  docker build -t attack-triage .
# Run:    docker run --rm -e ANTHROPIC_API_KEY attack-triage triage examples/sample_report.txt

FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Dependencies first so this layer is cached across code changes.
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY attack_triage/ attack_triage/
COPY eval/ eval/
COPY examples/ examples/
COPY tests/ tests/

# Bake the ATT&CK knowledge base into the image so containers start offline
# and every run uses the same ATT&CK release.
RUN python -c "from attack_triage import attack_data; attack_data.download()"

# Run as an unprivileged user.
RUN useradd --create-home --uid 10001 triage && mkdir -p /app/results && chown -R triage /app/results
USER triage

ENTRYPOINT ["python", "-m", "attack_triage"]
CMD ["--help"]
