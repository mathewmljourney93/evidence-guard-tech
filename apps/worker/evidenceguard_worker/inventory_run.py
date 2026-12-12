"""Run inventory jobs with the existing durable worker and lease fencing."""

import argparse

from evidenceguard_persistence.db import create_db_engine, create_session_factory
from evidenceguard_persistence.inventory import KIND
from evidenceguard_persistence.settings import load_database_settings
from evidenceguard_worker.registry import HandlerRegistry
from evidenceguard_worker.review_wiring import build_inventory_handler
from evidenceguard_worker.runtime import DatabaseJobStore, run_worker
from evidenceguard_worker.shutdown import StopController, install_signal_handlers


def main() -> None:
    parser = argparse.ArgumentParser(description="EvidenceGuard inventory worker")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    engine = create_db_engine(load_database_settings())
    stop = StopController()
    restore = install_signal_handlers(stop)
    try:
        factory = create_session_factory(engine)
        run_worker(
            DatabaseJobStore(factory),
            HandlerRegistry([(KIND, build_inventory_handler(factory))]),
            stop=stop,
            once=args.once,
        )
    finally:
        restore()
        engine.dispose()


if __name__ == "__main__":
    main()
