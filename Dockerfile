FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    VIBEAUDIT_NO_CACHE=1

RUN groupadd --system vibeaudit && useradd --system --gid vibeaudit --create-home vibeaudit

WORKDIR /tmp/build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m pip install --no-cache-dir . && rm -rf /tmp/build

USER vibeaudit
WORKDIR /workspace

ENTRYPOINT ["vibeaudit"]
CMD ["--help"]
