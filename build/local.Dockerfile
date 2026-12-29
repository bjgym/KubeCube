# Copyright 2026 KubeCube Authors
# SPDX-License-Identifier: LicenseRef-MITC
# Native Go cross-compilation keeps target architecture executables out of RUN.
# The offline builder disables networking. For Git chart sources, supply a local
# BASE_IMAGE with Git (2.31+) and the CA bundle installed for the target platform.
ARG BASE_IMAGE=alpine:3.18
FROM ${BASE_IMAGE} AS cube
WORKDIR /
COPY cube /cube
COPY install-bundle/ /opt/kubecube/install/
ENV KUBECUBE_INSTALL_BUNDLE_DIR=/opt/kubecube/install
ENTRYPOINT ["/cube"]

FROM ${BASE_IMAGE} AS warden
WORKDIR /
COPY warden /warden
ENTRYPOINT ["/warden"]

FROM ${BASE_IMAGE} AS warden-init
WORKDIR /
COPY third-charts.tar.gz install_hotplug.sh /
ENV DOWNLOAD_CHARTS=false
CMD ["/bin/sh", "/install_hotplug.sh"]

FROM ${BASE_IMAGE} AS mcp
WORKDIR /
COPY kubecube-mcp /kubecube-mcp
ENTRYPOINT ["/kubecube-mcp"]
