# database.py
# Same pattern as Project 1, but this time our table stores USERS not todos.
# Notice how the structure is identical — this pattern repeats in every backend project.

import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "users.db")
# We name it users.db instead of todo.db — one db file per project is clean practice.


def get_connection():
    """Opens and returns a connection to the SQLite database."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row  # Rows behave like dicts — row["email"] instead of row[0]
    return conn


def init_db():
    """Creates the users table if it doesn't already exist."""
    conn = get_connection()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            email         TEXT    NOT NULL UNIQUE,
            password_hash TEXT    NOT NULL
        )
    """)
    # Breaking down the columns:
    # id            → auto-assigned unique number for each user (1, 2, 3...)
    # email         → the user's email address
    #   NOT NULL    → required, can't be empty
    #   UNIQUE      → no two users can have the same email (database enforces this)
    # password_hash → we NEVER store the real password, only the bcrypt hash of it
    #   NOT NULL    → required

    conn.commit()  # Save the table creation to disk
    conn.close()
