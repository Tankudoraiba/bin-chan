"""Run periodic expiry cleanup as a single deployment process."""

from apscheduler.schedulers.blocking import BlockingScheduler

from app import app, delete_expired_texts, init_db


def main():
    with app.app_context():
        init_db()

    scheduler = BlockingScheduler()
    scheduler.add_job(
        delete_expired_texts,
        trigger="interval",
        minutes=1,
        id="delete_expired_texts",
        max_instances=1,
        coalesce=True,
    )
    scheduler.start()


if __name__ == "__main__":
    main()
