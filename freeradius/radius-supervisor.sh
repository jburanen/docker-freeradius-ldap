#!/bin/sh
# PID 1 of the freeradius container: a tiny supervisor that keeps radiusd
# running. radius-admin applies CLIENT changes by terminating radiusd, which
# this loop relaunches -- FreeRADIUS reloads clients only on a full restart,
# never on SIGHUP (rule/users-file changes still use SIGHUP). Keeping the
# supervisor as PID 1 means the shared PID namespace survives a radiusd
# restart, so radius-admin stays up and can roll back a bad clients.conf.

# tee mirrors radiusd's stdout to the shared log volume via a fifo; fd 3
# holds the fifo open so tee does not hit EOF (and exit) each time radiusd
# restarts.
rm -f /tmp/log.pipe && mkfifo /tmp/log.pipe
tee -a /logs/radius.log < /tmp/log.pipe &
exec 3<>/tmp/log.pipe

# Forward SIGTERM so `docker stop` is clean.
stop=0
trap 'stop=1; kill "$rpid" 2>/dev/null' TERM INT

while [ "$stop" = 0 ]; do
	radiusd -f -l stdout > /tmp/log.pipe 2>&1 &
	rpid=$!
	wait "$rpid"
	# Throttle a crash loop so the panel's health check can see it and
	# roll back.
	[ "$stop" = 0 ] && sleep 1
done
