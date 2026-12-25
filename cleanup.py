"""Run periodic expiry cleanup as a single deployment process."""

import logging

from apscheduler.schedulers.blocking import BlockingScheduler

from app import app, delete_expired_texts, init_db

logger = logging.getLogger(__name__)


def run_cleanup():
    delete_expired_texts()
    logger.info("Expiry cleanup pass completed")


def main():
    logging.getLogger().setLevel(logging.INFO)
    with app.app_context():
        init_db()
    logger.info("Expiry cleanup service started; database=%s", app.config["DATABASE"])

    scheduler = BlockingScheduler()
    scheduler.add_job(
        run_cleanup,
        trigger="interval",
        minutes=1,
        id="delete_expired_texts",
        max_instances=1,
        coalesce=True,
    )
    scheduler.start()


if __name__ == "__main__":
    main()
