
import getpass

from auth import hash_password
from database import get_connection


SAMPLE_USERS = [
    "student1",
    "instructor1",
    "registrar1",
    "secadmin1"
]


def setup_sample_accounts():
    """Set secure password hashes for the sample accounts."""

    conn = get_connection()

    try:
        cursor = conn.cursor()

        # Confirm that all sample accounts exist.
        cursor.execute("SELECT username FROM Users")
        existing_users = {row[0] for row in cursor.fetchall()}

        missing_users = [
            username for username in SAMPLE_USERS
            if username not in existing_users
        ]

        if missing_users:
            print("Missing sample accounts:", missing_users)
            return

        updates = []

        for username in SAMPLE_USERS:
            print(f"\nSetting password for {username}")

            while True:
                password = getpass.getpass("Enter test password: ")
                confirmation = getpass.getpass("Confirm password: ")

                if not password:
                    print("Password cannot be empty.")
                    continue

                if password != confirmation:
                    print("Passwords do not match. Try again.")
                    continue

                break

            # Generate an Argon2id hash.
            password_hash = hash_password(password)

            updates.append((password_hash, username))

        # Update only the password_hash column.
        cursor.executemany(
            """
            UPDATE Users
            SET password_hash = ?
            WHERE username = ?
            """,
            updates
        )

        conn.commit()

        print("\nAll sample passwords have been hashed successfully!")

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


if __name__ == "__main__":
    setup_sample_accounts()
