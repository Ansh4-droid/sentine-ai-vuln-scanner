#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if ! command -v docker >/dev/null 2>&1; then
    echo "Docker was not found. Install Docker Engine with the Compose plugin and try again." >&2
    exit 1
fi

if [ ! -f .env ]; then
    cp .env.example .env
fi

if ! grep -q '^SECRET_KEY=.' .env; then
    if ! command -v openssl >/dev/null 2>&1; then
        echo "OpenSSL is required to generate a local secret. Install OpenSSL and try again." >&2
        exit 1
    fi
    secret=$(openssl rand -hex 48)
    if grep -q '^SECRET_KEY=' .env; then
        sed "s/^SECRET_KEY=.*/SECRET_KEY=$secret/" .env > .env.tmp
    else
        cat .env > .env.tmp
        printf '\nSECRET_KEY=%s\n' "$secret" >> .env.tmp
    fi
    mv .env.tmp .env
fi

exec docker compose up --build
