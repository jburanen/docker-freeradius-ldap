"""What the container runs: the web panel, or with RADIUS_ADMIN_UI=off only what
has to go on without it ("headless").

Headless, this does the setup of the first run and rotates the logs, and ctl.py
does everything else. It opens no port, has no sign-in, and does not exchange
anything with the other instances of a cluster. So it must not import app.py,
which needs the settings of the sign-in, or sync.py.
"""

import threading

import engine

log = engine.log


def warn_about_cluster():
    """What the panel would do for the cluster, and nobody does now."""
    if engine.CLUSTER_SECRET:
        log.warning("CLUSTER_SECRET is set, but without the web panel this instance is not "
                    "synced with the others of its cluster: changes made here are not sent to "
                    "them, and it does not accept theirs. Apply on each instance instead")
    waiting = {url: kinds for url, kinds in engine.load_pending().items()
               if kinds and isinstance(kinds, dict)}
    for url, kinds in waiting.items():
        log.warning("changes that are queued for %s (%s) will NOT be sent while the web panel "
                    "is off: apply them there by hand", url, ", ".join(sorted(kinds)))


def headless():
    log.info("radius-admin runs without its web panel: manage it with the Majakka plugin or "
             "ctl.py")
    warn_about_cluster()
    engine.startup()
    threading.Event().wait()  # the logs are rotated by a thread


def main():
    if not engine.UI_ENABLED:
        return headless()
    if engine.UI_SETTING not in ("on", "yes", "true", "1"):
        log.warning("RADIUS_ADMIN_UI is neither on nor off: %r. The web panel stays on",
                    engine.UI_SETTING)
    import app
    return app.main()


if __name__ == "__main__":
    main()
