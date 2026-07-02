import time
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

POLL_INTERVAL_SECONDS = 30


def run():
    log.info("Detection engine started. Polling every %ds.", POLL_INTERVAL_SECONDS)
    while True:
        log.info("Poll cycle — no active rules yet.")
        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()
