"""Standalone NetSentinel packet engine runner for the `sentinel-engine` container."""

import logging
import signal
import time

from netsentinel.api.engine_service import NetSentinelService

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("netsentinel.cli")


def main() -> None:
    svc = NetSentinelService()
    svc.start()
    logger.info("NetSentinel engine started (backend=%s)", svc.mitigation.backend.name)

    running = True

    def _stop(*_):
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    try:
        while running:
            time.sleep(5)
            stats = svc.get_stats()
            logger.info(
                "pps=%d active_flows=%d alerts=%d blocked=%d",
                stats["pps"],
                stats["active_flows"],
                stats["alerts_count"],
                stats["blocked_count"],
            )
    finally:
        svc.stop()


if __name__ == "__main__":
    main()
