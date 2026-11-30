"""Tiny PostgreSQL helper (psycopg 3). Every query in the services is parameterised."""

from __future__ import annotations

import os
import time
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row

DSN = os.environ.get("DATABASE_URL", "")


@contextmanager
def connect():
    with psycopg.connect(DSN, row_factory=dict_row, connect_timeout=5) as conn:
        yield conn


def wait_for_database(attempts: int = 30, delay: float = 2.0) -> None:
    for attempt in range(1, attempts + 1):
        try:
            with connect() as conn:
                conn.execute("SELECT 1")
            return
        except psycopg.OperationalError:
            if attempt == attempts:
                raise
            time.sleep(delay)
