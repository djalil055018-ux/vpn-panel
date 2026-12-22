FROM python:3.14.10-slim-trixie@sha256:9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f

LABEL org.opencontainers.image.title="PAUK commerce bot" \
      org.opencontainers.image.version="2.1.26" \
      org.opencontainers.image.source="https://github.com/djalil055018-ux/vpn-panel"

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app

COPY pgdg.asc /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
RUN set -eu; \
    printf '%s  %s\n' '0144068502a1eddd2a0280ede10ef607d1ec592ce819940991203941564e8e76' '/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc' | sha256sum -c -; \
    printf '%s\n' 'Types: deb' 'URIs: https://apt.postgresql.org/pub/repos/apt' 'Suites: trixie-pgdg' 'Components: main' 'Architectures: amd64' 'Signed-By: /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc' > /etc/apt/sources.list.d/pgdg.sources; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates 'postgresql-client-18=18.7-1.pgdg13+5'; \
    rm -rf /var/lib/apt/lists/*

COPY requirements.lock /app/requirements.lock
RUN python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r /app/requirements.lock

COPY app /app/app
COPY assets /app/assets
COPY VERSION /app/VERSION
RUN groupadd --gid 10001 paukbot && \
    useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin paukbot && \
    install -d -m 700 -o 10001 -g 10001 /app/backups

USER 10001:10001
VOLUME ["/app/backups"]
EXPOSE 8088
CMD ["python", "-m", "app.main"]
