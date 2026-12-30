# The official FreeRADIUS image plus this project's configuration and the
# PID-1 supervisor. Nothing site-specific is baked in: every such value is an
# $ENV{...} reference that FreeRADIUS expands at startup.
#
# Use an -alpine base: its libldap links OpenSSL like FreeRADIUS itself, while
# the Ubuntu-based image mixes GnuTLS/OpenSSL and warns of possible crashes.
ARG FREERADIUS_IMAGE=freeradius/freeradius-server:3.2.7-alpine
FROM ${FREERADIUS_IMAGE}

# /etc/raddb is a symlink to /opt/etc/raddb in the official image.
COPY raddb/ /opt/etc/raddb/
COPY --chmod=755 radius-supervisor.sh /usr/local/bin/radius-supervisor
# The official entrypoint sets this, but `docker compose exec freeradius
# radtest ...` does not go through it.
ENV PATH=/opt/sbin:/opt/bin:$PATH

RUN mkdir -p /opt/etc/raddb/clients-generated /logs

LABEL org.opencontainers.image.title="freeradius-ldap" \
      org.opencontainers.image.description="FreeRADIUS backed by LDAP / Active Directory" \
      org.opencontainers.image.source="https://github.com/jburanen/docker-freeradius-ldap" \
      org.opencontainers.image.licenses="GPL-2.0-only" \
      io.github.jburanen.freeradius-ldap.role="server"

# The official entrypoint stays, so `docker compose run --rm freeradius
# radiusd -X` still gives debug mode.
CMD ["/usr/local/bin/radius-supervisor"]
