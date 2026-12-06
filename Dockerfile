# VoxGuard one-command build and run:
#   docker build -t voxguard . && docker run --rm voxguard
# Runs the unit and invariant tests, then scores the sample evaluation data end to end.
# Dependencies are installed from the hashed lockfile (--require-hashes), so the build is reproducible.
FROM python:3.12.10-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN useradd --create-home --uid 10001 voxguard
WORKDIR /voxguard

COPY backend/requirements.txt backend/requirements-dev.txt backend/requirements.lock.txt backend/
RUN pip install --require-hashes -r backend/requirements.lock.txt

COPY backend backend
COPY scripts scripts
COPY datasets datasets
COPY reports/detection reports/detection
COPY docs docs
COPY frontend/src/data frontend/src/data
COPY src src
COPY tests tests

USER voxguard
WORKDIR /voxguard/backend
CMD ["sh", "-c", "python -m pytest tests/unit -q -p no:cacheprovider && python ../scripts/run_demo.py"]
