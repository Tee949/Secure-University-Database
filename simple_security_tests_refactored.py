import base64
import sqlite3
import sys
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import access_control
import auth
import database
import encryption


def report(name, expected, actual, results):
    passed = expected == actual
    results.append(passed)
    print(f"[{'PASS' if passed else 'FAIL'}] {name}")
    print(f"       expected: {expected}; actual: {actual}")


def run():
    results = []

    with tempfile.TemporaryDirectory() as temp_dir:
        database.DB_NAME = str(Path(temp_dir) / "university.db")
        encryption.KEY_FILE = Path(temp_dir) / "secret.key"

        database.create_tables()
        database.insert_sample_data()

        conn = database.get_connection()
        try:
            cursor = conn.cursor()

            cursor.executemany(
                "UPDATE Users SET password_hash = ? WHERE username = ?",
                [
                    (auth.hash_password("StudentPass1!"), "student1"),
                    (auth.hash_password("InstructorPass1!"), "instructor1"),
                    (auth.hash_password("RegistrarPass1!"), "registrar1"),
                    (auth.hash_password("AdminPass1!"), "secadmin1"),
                ],
            )

            cursor.execute(
                "INSERT INTO Users (username, password_hash) VALUES (?, ?)",
                ("ta1", auth.hash_password("TeachingAssistantPass1!")),
            )
            ta_user_id = cursor.lastrowid
            ta_role_id = cursor.execute(
                "SELECT role_id FROM Roles WHERE role_name = ?",
                ("Teaching Assistant",),
            ).fetchone()[0]
            cursor.execute(
                "INSERT INTO UserRoles (user_id, role_id) VALUES (?, ?)",
                (ta_user_id, ta_role_id),
            )
            cursor.execute(
                """
                INSERT INTO Students (user_id, full_name, email, program)
                VALUES (?, ?, ?, ?)
                """,
                (ta_user_id, "Taylor Assistant", "ta@university.ca", "Computer Science"),
            )
            assigned_course_id = cursor.execute(
                "SELECT course_id FROM Courses WHERE course_code = ?",
                ("CS2413",),
            ).fetchone()[0]
            cursor.execute(
                "INSERT INTO TAAssignments (ta_user_id, course_id) VALUES (?, ?)",
                (ta_user_id, assigned_course_id),
            )
            cursor.execute(
                """
                INSERT INTO Courses (course_code, course_name, instructor_user_id)
                VALUES (?, ?, NULL)
                """,
                ("CS9999", "Unassigned Course"),
            )
            unassigned_course_id = cursor.lastrowid
            conn.commit()

            student_user_id = cursor.execute(
                "SELECT user_id FROM Users WHERE username = ?",
                ("student1",),
            ).fetchone()[0]
            instructor_user_id = cursor.execute(
                "SELECT user_id FROM Users WHERE username = ?",
                ("instructor1",),
            ).fetchone()[0]
            registrar_user_id = cursor.execute(
                "SELECT user_id FROM Users WHERE username = ?",
                ("registrar1",),
            ).fetchone()[0]
            security_admin_user_id = cursor.execute(
                "SELECT user_id FROM Users WHERE username = ?",
                ("secadmin1",),
            ).fetchone()[0]
            student_id = cursor.execute(
                "SELECT student_id FROM Students WHERE user_id = ?",
                (student_user_id,),
            ).fetchone()[0]
            enrollment_id = cursor.execute(
                "SELECT enrollment_id FROM Enrollments WHERE student_id = ?",
                (student_id,),
            ).fetchone()[0]

            authenticated = auth.authenticate_user("student1", "StudentPass1!")
            report(
                "Valid authentication",
                "student1",
                authenticated["username"] if authenticated else None,
                results,
            )
            report(
                "Invalid authentication",
                None,
                auth.authenticate_user("student1", "wrong-password"),
                results,
            )

            report(
                "Student can read own record",
                True,
                access_control.check_access(
                    student_user_id,
                    "student:read_own",
                    student_id=student_id,
                ),
                results,
            )
            report(
                "Student cannot delete own record",
                True,
                _permission_denied(
                    student_user_id,
                    "student:delete",
                    student_id=student_id,
                ),
                results,
            )

            report(
                "Instructor can access assigned course",
                True,
                access_control.check_access(
                    instructor_user_id,
                    "course:read_assigned",
                    course_id=assigned_course_id,
                ),
                results,
            )
            report(
                "Instructor cannot access unassigned course",
                False,
                access_control.check_access(
                    instructor_user_id,
                    "course:read_assigned",
                    course_id=unassigned_course_id,
                ),
                results,
            )
            report(
                "Instructor can read a student in assigned course",
                True,
                access_control.check_access(
                    instructor_user_id,
                    "student:read_in_assigned_course",
                    student_id=student_id,
                    course_id=assigned_course_id,
                ),
                results,
            )
            report(
                "Instructor cannot read student outside assigned course",
                False,
                access_control.check_access(
                    instructor_user_id,
                    "student:read_in_assigned_course",
                    student_id=student_id,
                    course_id=unassigned_course_id,
                ),
                results,
            )

            registrar_permissions = access_control.get_permissions(
                registrar_user_id
            )
            report(
                "Registrar has student, course, enrollment, and grade permissions",
                True,
                {
                    "student:list",
                    "student:read_all",
                    "course:create",
                    "enrollment:read_all",
                    "grade:read_all",
                    "grade:update_all",
                }.issubset(registrar_permissions),
                results,
            )
            report(
                "Registrar can access existing student and enrollment records",
                True,
                access_control.check_access(
                    registrar_user_id,
                    "student:read_all",
                    student_id=student_id,
                )
                and access_control.check_access(
                    registrar_user_id,
                    "grade:read_one",
                    enrollment_id=enrollment_id,
                ),
                results,
            )
            report(
                "Registrar cannot manage user roles",
                False,
                access_control.has_permission(registrar_user_id, "roles:assign"),
                results,
            )

            security_admin_permissions = access_control.get_permissions(
                security_admin_user_id
            )
            report(
                "Security Administrator has role-management permissions",
                True,
                {
                    "users:list_basic",
                    "roles:read",
                    "roles:assign",
                    "roles:revoke",
                }.issubset(security_admin_permissions),
                results,
            )
            academic_permissions = set().union(
                *(
                    permissions
                    for role_name, permissions in access_control.ROLE_PERMISSIONS.items()
                    if role_name != "Security Administrator"
                )
            )
            report(
                "Security Administrator has no academic permissions",
                True,
                academic_permissions.isdisjoint(security_admin_permissions),
                results,
            )
            role_context = {
                "target_user_id": student_user_id,
                "role_name": "Instructor",
            }
            report(
                "Security Administrator can authorize a role assignment",
                True,
                access_control.check_access(
                    security_admin_user_id,
                    "roles:assign",
                    **role_context,
                ),
                results,
            )
            report(
                "Security Administrator cannot revoke an unassigned role",
                False,
                access_control.check_access(
                    security_admin_user_id,
                    "roles:revoke",
                    **role_context,
                ),
                results,
            )
            instructor_role_id = cursor.execute(
                "SELECT role_id FROM Roles WHERE role_name = ?",
                ("Instructor",),
            ).fetchone()[0]
            cursor.execute(
                "INSERT INTO UserRoles (user_id, role_id) VALUES (?, ?)",
                (student_user_id, instructor_role_id),
            )
            conn.commit()
            report(
                "Security Administrator can authorize revoking an assigned role",
                True,
                access_control.check_access(
                    security_admin_user_id,
                    "roles:revoke",
                    **role_context,
                ),
                results,
            )
            cursor.execute(
                "DELETE FROM UserRoles WHERE user_id = ? AND role_id = ?",
                (student_user_id, instructor_role_id),
            )
            conn.commit()
            report(
                "Security Administrator cannot change own role assignment",
                False,
                access_control.check_access(
                    security_admin_user_id,
                    "roles:assign",
                    target_user_id=security_admin_user_id,
                    role_name="Instructor",
                ),
                results,
            )

            ta_permissions = access_control.get_permissions(ta_user_id)
            report(
                "Teaching Assistant inherits Student permissions",
                True,
                {"student:read_own", "course:list"}.issubset(ta_permissions),
                results,
            )
            report(
                "Teaching Assistant lacks instructor grade permission",
                False,
                "grade:update_assigned_course" in ta_permissions,
                results,
            )
            report(
                "Teaching Assistant can access assigned course",
                True,
                access_control.check_access(
                    ta_user_id,
                    "course:read_assigned",
                    course_id=assigned_course_id,
                ),
                results,
            )
            report(
                "Teaching Assistant cannot access unassigned course",
                False,
                access_control.check_access(
                    ta_user_id,
                    "course:read_assigned",
                    course_id=unassigned_course_id,
                ),
                results,
            )

            generated_key = encryption.generate_key()
            plaintext = "Sample Student|Computer Science"
            token = encryption.encrypt_field(
                plaintext, generated_key, "student:profile"
            )
            report(
                "Encryption round trip",
                plaintext,
                encryption.decrypt_field(
                    token, generated_key, "student:profile"
                ),
                results,
            )

            raw_email, raw_program = cursor.execute(
                "SELECT email, program FROM Students WHERE student_id = ?",
                (student_id,),
            ).fetchone()
            raw_grade = cursor.execute(
                "SELECT grade FROM Enrollments WHERE enrollment_id = ?",
                (enrollment_id,),
            ).fetchone()[0]
            key = encryption.load_key()
            report(
                "Raw database email is unreadable ciphertext",
                True,
                raw_email != "student1@university.ca"
                and encryption.decrypt_field(
                    raw_email, key, f"students:{student_id}:email"
                )
                == "student1@university.ca",
                results,
            )
            report(
                "Raw database program is unreadable ciphertext",
                True,
                raw_program != "Computer Science"
                and encryption.decrypt_field(
                    raw_program, key, f"students:{student_id}:program"
                )
                == "Computer Science",
                results,
            )
            report(
                "Raw database grade is unreadable ciphertext",
                True,
                raw_grade != "A"
                and encryption.decrypt_field(
                    raw_grade, key, f"enrollment:{enrollment_id}:grade"
                )
                == "A",
                results,
            )

            tampered_data = bytearray(base64.b64decode(token))
            tampered_data[12] ^= 1
            tampered_token = base64.b64encode(tampered_data).decode("ascii")
            tampering_rejected = _invalid_tag(
                tampered_token, generated_key, "student:profile"
            )
            report(
                "Tampered ciphertext is rejected",
                True,
                tampering_rejected,
                results,
            )
            report(
                "Incorrect encryption context is rejected",
                True,
                _invalid_tag(token, generated_key, "student:grades"),
                results,
            )
            first_loaded_key = encryption.load_key()
            second_loaded_key = encryption.load_key()
            report(
                "Encryption key persists",
                True,
                first_loaded_key == second_loaded_key
                and encryption.KEY_FILE.exists(),
                results,
            )

            foreign_keys_enabled = (
                conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
            )
            report(
                "Database foreign-key enforcement",
                True,
                foreign_keys_enabled,
                results,
            )

            duplicate_role_rejected = False
            student_role_id = cursor.execute(
                "SELECT role_id FROM Roles WHERE role_name = ?",
                ("Student",),
            ).fetchone()[0]
            try:
                cursor.execute(
                    "INSERT INTO UserRoles (user_id, role_id) VALUES (?, ?)",
                    (student_user_id, student_role_id),
                )
                conn.commit()
            except sqlite3.IntegrityError:
                duplicate_role_rejected = True
                conn.rollback()
            report(
                "Duplicate role assignment is rejected",
                True,
                duplicate_role_rejected,
                results,
            )
        finally:
            conn.close()

    passed = sum(results)
    total = len(results)
    print(f"\nSummary: {passed}/{total} checks passed.")
    if passed != total:
        raise SystemExit(1)


def _permission_denied(user_id, permission, **context):
    try:
        access_control.require_access(user_id, permission, **context)
    except PermissionError:
        return True
    return False


def _invalid_tag(token, key, context):
    try:
        encryption.decrypt_field(token, key, context)
    except InvalidTag:
        return True
    return False


if __name__ == "__main__":
    run()
