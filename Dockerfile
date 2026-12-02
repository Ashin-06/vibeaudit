FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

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
