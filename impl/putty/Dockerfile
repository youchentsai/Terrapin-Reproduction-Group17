# Dockerfile for PuTTY 0.79 (client only; based on Debian Bullseye)

ARG VERSION=0.79

FROM debian:bullseye AS putty-client
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

RUN sed -i -e "s|deb.debian.org|archive.debian.org|g" -e "s|security.debian.org|archive.debian.org|g" -e "/bullseye-updates/d" /etc/apt/sources.list && apt-get -o Acquire::Check-Valid-Until=false update && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        build-essential \
        libssl-dev \
        zlib1g-dev \
        libgtk-3-0 \
        libgtk-3-dev \
        cmake \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /usr/bin/putty
ARG VERSION
COPY source/putty-${VERSION}.tar.gz /usr/bin/putty/
RUN tar xzf putty-${VERSION}.tar.gz --strip-components=1 -C . \
    && rm -rf putty-0.79.tar.gz

RUN cmake . && \
    cmake --build . && \
    cmake --build . --target install

COPY files/sshhostkeys /root/.putty/

LABEL "ssh.implementation.name"="putty" \
    "ssh.implementation.version"="${VERSION}" \
    "ssh.implementation.type"="client"
ENTRYPOINT [ "/usr/local/bin/plink" ]

