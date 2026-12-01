from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from config import DATABASE_URL


class Base(DeclarativeBase):
    pass


connect_args = {"check_same_thread": False, "timeout": 30} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

if engine.dialect.name == "sqlite":
    @event.listens_for(engine, "connect")
    def configure_sqlite(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=30000")
        cursor.close()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    if engine.dialect.name == "sqlite" and not DATABASE_URL.endswith(":memory:"):
        with engine.connect() as connection:
            connection.execute(text("PRAGMA journal_mode=WAL"))
    Base.metadata.create_all(bind=engine)
    if "targets" in inspect(engine).get_table_names():
        columns = {column["name"] for column in inspect(engine).get_columns("targets")}
        if "local_lab" not in columns:
            with engine.begin() as connection:
                connection.execute(text("ALTER TABLE targets ADD COLUMN local_lab BOOLEAN NOT NULL DEFAULT 0"))
