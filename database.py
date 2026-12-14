
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from security.encryption import encrypt_data, decrypt_data

DATABASE = "users.db"


def get_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            sensitive_data TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


def register_user(username, password, sensitive_data, aes_key):
    connection = get_connection()

    try:
        password_hash = generate_password_hash(password)
        encrypted_data = encrypt_data(sensitive_data, aes_key)

        connection.execute(
            """INSERT INTO users
            (username, password_hash, sensitive_data)
            VALUES (?, ?, ?)""",
            (username, password_hash, encrypted_data)
        )

        connection.commit()
        return True

    except sqlite3.IntegrityError:
        return False

    finally:
        connection.close()


def verify_user(username, password):
    connection = get_connection()

    user = connection.execute(
        "SELECT * FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    connection.close()

    if user and check_password_hash(user["password_hash"], password):
        return dict(user)

    return None


def get_decrypted_data(encrypted_data, aes_key):
    return decrypt_data(encrypted_data, aes_key)
