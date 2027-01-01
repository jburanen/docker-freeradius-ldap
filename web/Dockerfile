FROM python:3.12-alpine

RUN pip install --no-cache-dir \
	flask==3.0.3 \
	ldap3==2.9.1 \
	waitress==3.0.2

COPY app /app
WORKDIR /app

# The FreeRADIUS image that the server image of the same release is built on:
# the footer's version fallback when reading the running binary is blocked.
ARG FREERADIUS_IMAGE=freeradius/freeradius-server:3.2.7-alpine
ENV FREERADIUS_IMAGE=${FREERADIUS_IMAGE}

# The commit, only for development builds: the panel shows it as the build number.
ARG COMMIT=""
ENV RADIUS_ADMIN_COMMIT=${COMMIT}

# The Majakka plugin finds the panel's container by the role label.
LABEL org.opencontainers.image.title="freeradius-ldap-admin" \
      org.opencontainers.image.description="Web admin panel for docker-freeradius-ldap" \
      org.opencontainers.image.source="https://github.com/jburanen/docker-freeradius-ldap" \
      org.opencontainers.image.licenses="GPL-2.0-only" \
      io.github.jburanen.freeradius-ldap.role="admin"

EXPOSE 8080
CMD ["python", "main.py"]
