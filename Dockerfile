# Copyright (C) 2026 Lance Duvall
# Project: <https://github.com/lanz/nessus-mcp>
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The container image: the release's static Linux binary in a minimal base that runs as
# a user without privileges. Build the binaries first with scripts/build-release.sh,
# which leaves them in dist/docker; then, for example:
#
#   docker buildx build --platform linux/amd64,linux/arm64 -t nessus-mcp .
#
# Run it over stdio, as MCP clients do, with the scanner's settings in the environment
# and, for the report tools, a folder of .nessus files mounted read-only:
#
#   docker run -i --rm -e NESSUS_URL -e NESSUS_ACCESS_KEY -e NESSUS_SECRET_KEY \
#     --mount type=bind,src="$HOME/nessus-reports",dst=/reports,readonly \
#     -e NESSUS_MCP_REPORT_DIRS=/reports ghcr.io/lanz/nessus-mcp
#
# Inside the container, localhost is the container itself: give NESSUS_URL the scanner's
# host name, or, with Docker Desktop, host.docker.internal for a scanner on this computer.

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

ARG TARGETARCH

LABEL io.modelcontextprotocol.server.name="io.github.lanz/nessus-mcp" \
      org.opencontainers.image.title="Nessus MCP" \
      org.opencontainers.image.description="Query your Tenable Nessus scanner and .nessus reports from any MCP client" \
      org.opencontainers.image.source="https://github.com/lanz/nessus-mcp" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

COPY dist/docker/linux_${TARGETARCH}/nessus-mcp /usr/local/bin/nessus-mcp
# A folder owned by the user the server runs as, for the write tools' default audit log
# (/data/config/nessus-mcp/audit.log). Mount a volume on /data to keep it.
COPY --chown=nonroot:nonroot dist/docker/data /data

ENV XDG_CONFIG_HOME=/data/config

ENTRYPOINT ["/usr/local/bin/nessus-mcp"]
CMD ["serve"]
