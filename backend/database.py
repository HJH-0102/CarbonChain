"""Database configuration for PostgreSQL production and SQLite development."""
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker, declarative_base

from config import DATABASE_URL

engine_options = {"pool_pre_ping": True}
if DATABASE_URL.startswith("sqlite:"):
    engine_options["connect_args"] = {"check_same_thread": False}
else:
    engine_options.update({"pool_size": 10, "max_overflow": 20, "pool_recycle": 1800})
engine = create_engine(DATABASE_URL, **engine_options)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    """依赖注入：获取数据库会话"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """初始化数据库表"""
    Base.metadata.create_all(bind=engine)


def ensure_local_v41_schema():
    """Create v4.1 signing-key tables for existing local SQLite workspaces."""
    if engine.dialect.name != "sqlite":
        return
    # Table creation is handled through SQLAlchemy metadata in startup. Keeping this hook makes
    # the local development sequence explicit alongside incremental upgrades.
    Base.metadata.create_all(bind=engine)


def ensure_local_v42_columns():
    """Add public-data provenance fields to the local emission-factor catalog."""
    if engine.dialect.name != "sqlite":
        return
    required = {
        "source_title": "VARCHAR(256)", "source_url": "TEXT", "geography": "VARCHAR(64)",
        "reference_year": "VARCHAR(16)", "boundary": "VARCHAR(64)",
        "quality_level": "VARCHAR(32) NOT NULL DEFAULT 'literature'", "license_note": "VARCHAR(256)",
        "citation": "TEXT", "is_public": "BOOLEAN NOT NULL DEFAULT 0",
    }
    with engine.begin() as connection:
        columns = {item["name"] for item in inspect(connection).get_columns("emission_factors")}
        for column_name, definition in required.items():
            if column_name not in columns:
                connection.execute(text(f"ALTER TABLE emission_factors ADD COLUMN {column_name} {definition}"))


def ensure_local_v43_regions():
    """Add region ownership metadata to existing local SQLite databases."""
    if engine.dialect.name != "sqlite":
        return
    required = {
        "users": {
            "region": "VARCHAR(64) NOT NULL DEFAULT '华东地区'",
            "province": "VARCHAR(32) NOT NULL DEFAULT '江苏省'",
            "city": "VARCHAR(32) NOT NULL DEFAULT '常州市'",
            "district": "VARCHAR(32) NOT NULL DEFAULT '新北区'",
            "street": "VARCHAR(128) NOT NULL DEFAULT '示范产业园'",
        },
        "enterprises": {
            "region": "VARCHAR(64) NOT NULL DEFAULT '华东地区'",
            "province": "VARCHAR(32) NOT NULL DEFAULT '江苏省'",
            "city": "VARCHAR(32) NOT NULL DEFAULT '常州市'",
            "district": "VARCHAR(32) NOT NULL DEFAULT '新北区'",
            "street": "VARCHAR(128) NOT NULL DEFAULT '示范产业园'",
        },
    }
    with engine.begin() as connection:
        for table_name, definitions in required.items():
            columns = {item["name"] for item in inspect(connection).get_columns(table_name)}
            for column_name, definition in definitions.items():
                if column_name not in columns:
                    connection.execute(text(
                        f"ALTER TABLE {table_name} ADD COLUMN {column_name} {definition}"
                    ))
        for column_name in ("longitude", "latitude"):
            if column_name not in columns:
                connection.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {column_name} FLOAT"))
    with engine.begin() as connection:
        for table_name in ("users", "enterprises"):
            columns = {item["name"] for item in inspect(connection).get_columns(table_name)}
            definitions = {
                "province_code": "VARCHAR(12)", "city_code": "VARCHAR(12)",
                "district_code": "VARCHAR(12)", "data_quality": "VARCHAR(24) NOT NULL DEFAULT 'self_declared'",
                "source_type": "VARCHAR(32) NOT NULL DEFAULT 'registration'",
                "verification_level": "VARCHAR(24) NOT NULL DEFAULT 'unverified'",
            }
            for column_name, definition in definitions.items():
                if column_name not in columns:
                    connection.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {definition}"))
        columns = {item["name"] for item in inspect(connection).get_columns("batteries")}
        for column_name, definition in {
            "data_quality": "VARCHAR(24) NOT NULL DEFAULT 'demonstration'",
            "source_type": "VARCHAR(32) NOT NULL DEFAULT 'enterprise_declaration'",
            "verification_level": "VARCHAR(24) NOT NULL DEFAULT 'offchain_reviewed'",
        }.items():
            if column_name not in columns:
                connection.execute(text(f"ALTER TABLE batteries ADD COLUMN {column_name} {definition}"))
