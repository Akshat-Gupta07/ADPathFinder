# ADPathFinder — containerized CLI.
#
# This container is read-only in behavior (nothing in the app writes to AD),
# but it does need outbound LDAP/LDAPS (389/636) reachability to the target
# domain controller at `collect` time, and local volumes for input/output
# when used offline (analyze/graph/paths/report).

FROM python:3.11-slim AS base

RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libkrb5-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt pyproject.toml ./
COPY src ./src
COPY config ./config

RUN pip install --no-cache-dir -r requirements.txt \
 && pip install --no-cache-dir -e .

# Non-root execution — this is a security tool, it should not run as root
# inside its own container any more than it needs domain-admin outside one.
RUN useradd --create-home --shell /bin/bash adpathfinder
USER adpathfinder

ENTRYPOINT ["adpathfinder"]
CMD ["--help"]
