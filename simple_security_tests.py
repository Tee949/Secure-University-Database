import importlib.util
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "Secure-University-Database"
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


def load_module(name, file_path):
    spec = importlib.util.spec_from_file_location(name, file_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


encryption = load_module("project_encryption", ROOT / "encryption.py")
database = __import__("database")
auth = __import__("auth")
access_control = __import__("access_control")


class DriverSecurityDemo:
    def __init__(self):
        self.temp_dir = Path(tempfile.mkdtemp())
        self.db_path = self.temp_dir / "university.db"
        self.key_path = self.temp_dir / "secret.key"

        database.DB_NAME = str(self.db_path)
        encryption.KEY_FILE = self.key_path

        database.create_tables()
        self.conn = database.get_connection()

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass
        for path in [self.db_path, self.key_path]:
            if path.exists():
                path.unlink()

    def create_role(self, role_name):
        cursor = self.conn.cursor()
        cursor.execute("INSERT OR IGNORE INTO Roles (role_name) VALUES (?)", (role_name,))
        self.conn.commit()

    def create_user(self, username, password, role_name):
        cursor = self.conn.cursor()
        role_id = cursor.execute(
            "SELECT role_id FROM Roles WHERE role_name = ?",
            (role_name,),
        ).fetchone()[0]

        cursor.execute(
            "INSERT INTO Users (username, password_hash) VALUES (?, ?)",
            (username, auth.hash_password(password)),
        )
        user_id = cursor.execute(
            "SELECT user_id FROM Users WHERE username = ?",
            (username,),
        ).fetchone()[0]
        cursor.execute(
            "INSERT INTO UserRoles (user_id, role_id) VALUES (?, ?)",
            (user_id, role_id),
        )
        self.conn.commit()
        return user_id

    def create_student_record(self, user_id, full_name, email, program):
        cursor = self.conn.cursor()
        cursor.execute(
            "INSERT INTO Students (user_id, full_name, email, program) VALUES (?, ?, ?, ?)",
            (user_id, full_name, email, program),
        )
        self.conn.commit()
        return cursor.execute(
            "SELECT student_id FROM Students WHERE user_id = ?",
            (user_id,),
        ).fetchone()[0]

    def run(self):
        print("Running security workflow driver...\n")

        self.create_role("Student")
        self.create_role("Instructor")
        self.create_role("Registrar")
        print("1. Roles created successfully.")

        student_id = self.create_user("student1", "StudentPass1!", "Student")
        instructor_id = self.create_user("instructor1", "InstructorPass1!", "Instructor")
        print(f"2. Users created: student1={student_id}, instructor1={instructor_id}")

        record_id = self.create_student_record(
            student_id,
            "Alice Student",
            "alice@university.ca",
            "Computer Science",
        )
        print(f"3. Student record created with student_id={record_id}.")

        key = encryption.generate_key()
        original = "Alice Student|Computer Science|alice@university.ca"
        token = encryption.encrypt_field(original, key, "student:profile")
        decrypted = encryption.decrypt_field(token, key, "student:profile")
        print(f"4. Encryption/Decryption test: {decrypted == original}")

        allowed = access_control.check_access(student_id, "student:read_own", student_id=record_id)
        print(f"5. Role-based access allowed for own record: {allowed}")

        try:
            access_control.require_access(student_id, "student:delete", student_id=record_id)
            print("6. Unauthorized delete test: unexpectedly allowed")
        except PermissionError:
            print("6. Unauthorized delete correctly rejected.")

        user = auth.authenticate_user("student1", "StudentPass1!")
        print(f"7. Authentication successful: {user is not None}")

        try:
            cursor = self.conn.cursor()
            role_id = cursor.execute(
                "SELECT role_id FROM Roles WHERE role_name = 'Student'"
            ).fetchone()[0]
            cursor.execute(
                "INSERT INTO UserRoles (user_id, role_id) VALUES (?, ?)",
                (student_id, role_id),
            )
            self.conn.commit()
            print("8. Duplicate role assignment: unexpectedly allowed")
        except sqlite3.IntegrityError:
            print("8. Duplicate role assignment correctly blocked by database.")

        print("\nSecurity workflow driver completed successfully.")


if __name__ == "__main__":
    demo = DriverSecurityDemo()
    try:
        demo.run()
    finally:
        demo.close()
