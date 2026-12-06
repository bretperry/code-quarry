import os

import psycopg
from pgvector.psycopg import register_vector

DSN = os.environ.get("DATABASE_URL", "postgresql://postgres:postgres@localhost:5433/code_scry")
MODEL = "BAAI/bge-small-en-v1.5"  # 384 dims; must match vector(384) in schema.sql
QUERY_PREFIX = "Represent this sentence for searching relevant passages: "


def connect() -> psycopg.Connection:
    conn = psycopg.connect(DSN)
    register_vector(conn)
    return conn
