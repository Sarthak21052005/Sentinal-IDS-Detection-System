
from sqlalchemy import inspect, text

from backend.database.database import engine


# Columns required by the updated SecurityEvent model.
REQUIRED_COLUMNS = {
    "source_mac": "VARCHAR(17)",
    "destination_mac": "VARCHAR(17)",
    "source_port": "INTEGER",
    "destination_port": "INTEGER",
    "packet_size": "INTEGER",
    "interface": "VARCHAR(30)",
    "arp_operation": "INTEGER",
    "previous_mac": "VARCHAR(17)",
    "observed_mac": "VARCHAR(17)",
    "packet_details": "TEXT",
}


def migrate_database():
    inspector = inspect(engine)

    if "security_events" not in inspector.get_table_names():
        raise RuntimeError(
            "security_events table does not exist. "
            "Migration stopped."
        )

    existing_columns = {
        column["name"]
        for column in inspector.get_columns("security_events")
    }

    missing_columns = {
        name: column_type
        for name, column_type in REQUIRED_COLUMNS.items()
        if name not in existing_columns
    }

    if not missing_columns:
        print("Database is already up to date.")
        return

    print("Starting database migration...")

    with engine.begin() as connection:
        for column_name, column_type in missing_columns.items():
            statement = (
                f"ALTER TABLE security_events "
                f"ADD COLUMN {column_name} {column_type}"
            )

            connection.execute(text(statement))

            print(f"Added column: {column_name}")

    print("Database migration completed successfully.")

    updated_columns = {
        column["name"]
        for column in inspect(engine).get_columns("security_events")
    }

    print(f"Total columns after migration: {len(updated_columns)}")


if __name__ == "__main__":
    migrate_database()
