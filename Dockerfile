FROM docker.io/library/debian:trixie-slim AS build
RUN apt-get update \
	&& apt-get install -y --no-install-recommends \
		build-essential pkg-config curl ca-certificates xz-utils \
		libssl-dev zlib1g-dev libsqlite3-dev libsodium-dev libcurl4-openssl-dev \
	&& rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Makefile ./
RUN make get-git
COPY . .
ARG HARDENED_CFLAGS="-O2 -Wall -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE"
ARG HARDENED_LDFLAGS="-pie -Wl,-z,relro,-z,now"
RUN make -j"$(nproc)" NO_LUA=1 CFLAGS="$HARDENED_CFLAGS" LDFLAGS="$HARDENED_LDFLAGS" \
	&& make install NO_LUA=1 CFLAGS="$HARDENED_CFLAGS" LDFLAGS="$HARDENED_LDFLAGS" \
		DESTDIR=/out prefix=/usr CGIT_SCRIPT_PATH=/var/www/cgit

FROM docker.io/library/debian:trixie-slim
RUN apt-get update \
	&& apt-get install -y --no-install-recommends \
		lighttpd git curl jq ca-certificates \
		libsqlite3-0 libsodium23 libcurl4t64 zlib1g \
	&& rm -rf /var/lib/apt/lists/*
COPY --from=build /out/ /
COPY contrib/docker/lighttpd.conf /etc/lighttpd/cgit.conf
COPY contrib/docker/entrypoint.sh /usr/local/bin/cgit-entrypoint
COPY contrib/docker/mirror.sh /usr/local/bin/cgit-mirror
RUN chmod 755 /usr/local/bin/cgit-entrypoint /usr/local/bin/cgit-mirror
EXPOSE 8080
CMD ["/usr/local/bin/cgit-entrypoint"]
