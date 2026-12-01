# Small runtime image for attack-triage.
# Build:  docker build -t attack-triage .
# Run:    docker run --rm -e ANTHROPIC_API_KEY attack-triage triage examples/sample_report.txt
# API:    docker run --rm -p 8000:8000 attack-triage serve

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

# Train the technique classifier into the image and gate the build on its
# held-out test metrics: a model that regresses never ships.
RUN python -m attack_triage train --min-f1 0.50 --min-recall25 0.90

# Run as an unprivileged user.
RUN useradd --create-home --uid 10001 triage && mkdir -p /app/results && chown -R triage /app/results
USER triage

# `serve` runs the HTTP API on 8000 (used by the Helm chart); any other
# subcommand runs the CLI.
EXPOSE 8000
ENTRYPOINT ["python", "-m", "attack_triage"]
CMD ["--help"]
