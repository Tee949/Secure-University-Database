import getpass
import sqlite3

import access_control
import auth
import database
import encryption


# -------------------------------------------------
# GENERAL HELPERS
# -------------------------------------------------

def prompt_id(label):
    while True:
        value = input(label).strip()

        if value.isdigit() and int(value) > 0:
            return int(value)

        print("Please enter a valid positive ID.")


def get_student_id_for_user(conn, user_id):
    row = conn.execute(
        "SELECT student_id FROM Students WHERE user_id = ?",
        (user_id,)
    ).fetchone()

    return row[0] if row else None


def decrypt_student(student_id, full_name, email, program, key):
    return {
        "student_id": student_id,
        "full_name": full_name,
        "email": encryption.decrypt_field(
            email,
            key,
            f"students:{student_id}:email"
        ),
        "program": encryption.decrypt_field(
            program,
            key,
            f"students:{student_id}:program"
        )
    }


def decrypt_grade(enrollment_id, grade, key):
    if grade is None:
        return "Not assigned"

    return encryption.decrypt_field(
        grade,
        key,
        f"enrollment:{enrollment_id}:grade"
    )


# -------------------------------------------------
# AUTHENTICATION / MENU
# -------------------------------------------------

def login():
    print("\n=== Secure University Database ===")

    username = input("Username: ").strip()
    password = getpass.getpass("Password: ")

    user = auth.authenticate_user(username, password)

    if user is None:
        print("\nInvalid username or password.")
        return None

    print("\nLogin successful.")
    print(f"User: {user['username']}")
    print(f"Role(s): {', '.join(user['roles'])}")

    return user


def show_menu(user):
    options = access_control.get_menu_options(user["user_id"])

    if not options:
        print("\nNo actions are available for this account.")
        return None

    print("\n=== Available Actions ===")

    for number, option in enumerate(options, start=1):
        print(f"{number}. {option['label']}")

    print("0. Logout")

    while True:
        choice = input("\nSelect an option: ").strip()

        if choice == "0":
            return "logout"

        if choice.isdigit():
            index = int(choice) - 1

            if 0 <= index < len(options):
                return options[index]["id"]

        print("Invalid option. Try again.")


# -------------------------------------------------
# STUDENT ACTIONS
# -------------------------------------------------

def view_my_record(user):
    conn = database.get_connection()

    try:
        row = conn.execute(
            """
            SELECT student_id, full_name, email, program
            FROM Students
            WHERE user_id = ?
            """,
            (user["user_id"],)
        ).fetchone()

        if row is None:
            print("\nNo student record found.")
            return

        student_id, full_name, email, program = row

        access_control.require_menu_action(
            user["user_id"],
            "view_my_record",
            connection=conn,
            student_id=student_id
        )

        key = encryption.load_key()

        student = decrypt_student(
            student_id,
            full_name,
            email,
            program,
            key
        )

        print("\n=== My Student Record ===")
        print(f"Student ID: {student['student_id']}")
        print(f"Name: {student['full_name']}")
        print(f"Email: {student['email']}")
        print(f"Program: {student['program']}")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def view_my_enrollments(user):
    conn = database.get_connection()

    try:
        student_id = get_student_id_for_user(
            conn,
            user["user_id"]
        )

        if student_id is None:
            print("\nNo student record found.")
            return

        access_control.require_menu_action(
            user["user_id"],
            "view_my_enrollments",
            connection=conn,
            student_id=student_id
        )

        rows = conn.execute(
            """
            SELECT e.enrollment_id,
                   c.course_code,
                   c.course_name
            FROM Enrollments e
            JOIN Courses c
              ON e.course_id = c.course_id
            WHERE e.student_id = ?
            """,
            (student_id,)
        ).fetchall()

        print("\n=== My Enrollments ===")

        if not rows:
            print("No enrollments found.")
            return

        for enrollment_id, code, name in rows:
            print(
                f"Enrollment ID: {enrollment_id} | "
                f"{code} - {name}"
            )

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def view_my_grades(user):
    conn = database.get_connection()

    try:
        student_id = get_student_id_for_user(
            conn,
            user["user_id"]
        )

        if student_id is None:
            print("\nNo student record found.")
            return

        access_control.require_menu_action(
            user["user_id"],
            "view_my_grades",
            connection=conn,
            student_id=student_id
        )

        rows = conn.execute(
            """
            SELECT e.enrollment_id,
                   c.course_code,
                   c.course_name,
                   e.grade
            FROM Enrollments e
            JOIN Courses c
              ON e.course_id = c.course_id
            WHERE e.student_id = ?
            """,
            (student_id,)
        ).fetchall()

        key = encryption.load_key()

        print("\n=== My Grades ===")

        if not rows:
            print("No grades found.")
            return

        for enrollment_id, code, name, encrypted_grade in rows:
            grade = decrypt_grade(
                enrollment_id,
                encrypted_grade,
                key
            )

            print(f"{code} - {name}: {grade}")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def browse_courses(user):
    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "browse_courses",
            connection=conn
        )

        rows = conn.execute(
            """
            SELECT course_id, course_code, course_name
            FROM Courses
            ORDER BY course_code
            """
        ).fetchall()

        print("\n=== Courses ===")

        if not rows:
            print("No courses found.")
            return

        for course_id, code, name in rows:
            print(f"{course_id}. {code} - {name}")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def view_enrolled_course(user):
    course_id = prompt_id("Course ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "view_enrolled_course",
            connection=conn,
            course_id=course_id
        )

        row = conn.execute(
            """
            SELECT course_code, course_name
            FROM Courses
            WHERE course_id = ?
            """,
            (course_id,)
        ).fetchone()

        if row is None:
            print("\nCourse not found.")
            return

        print("\n=== Course ===")
        print(f"Course ID: {course_id}")
        print(f"Course Code: {row[0]}")
        print(f"Course Name: {row[1]}")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


# -------------------------------------------------
# INSTRUCTOR / TA ACTIONS
# -------------------------------------------------

def view_assigned_course(user):
    course_id = prompt_id("Course ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "view_assigned_course",
            connection=conn,
            course_id=course_id
        )

        row = conn.execute(
            """
            SELECT course_code, course_name
            FROM Courses
            WHERE course_id = ?
            """,
            (course_id,)
        ).fetchone()

        if row is None:
            print("\nCourse not found.")
            return

        print("\n=== Assigned Course ===")
        print(f"Course ID: {course_id}")
        print(f"Course Code: {row[0]}")
        print(f"Course Name: {row[1]}")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def view_course_roster(user):
    course_id = prompt_id("Course ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "view_course_roster",
            connection=conn,
            course_id=course_id
        )

        rows = conn.execute(
            """
            SELECT s.student_id, s.full_name
            FROM Enrollments e
            JOIN Students s
              ON e.student_id = s.student_id
            WHERE e.course_id = ?
            ORDER BY s.student_id
            """,
            (course_id,)
        ).fetchall()

        print("\n=== Course Roster ===")

        if not rows:
            print("No enrolled students.")
            return

        for student_id, full_name in rows:
            print(f"{student_id}. {full_name}")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def view_student_in_course(user):
    student_id = prompt_id("Student ID: ")
    course_id = prompt_id("Course ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "view_student_in_course",
            connection=conn,
            student_id=student_id,
            course_id=course_id
        )

        row = conn.execute(
            """
            SELECT student_id, full_name, email, program
            FROM Students
            WHERE student_id = ?
            """,
            (student_id,)
        ).fetchone()

        if row is None:
            print("\nStudent not found.")
            return

        key = encryption.load_key()

        student = decrypt_student(
            row[0],
            row[1],
            row[2],
            row[3],
            key
        )

        print("\n=== Student Details ===")
        print(f"Student ID: {student['student_id']}")
        print(f"Name: {student['full_name']}")
        print(f"Email: {student['email']}")
        print(f"Program: {student['program']}")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def view_course_grades(user):
    course_id = prompt_id("Course ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "view_course_grades",
            connection=conn,
            course_id=course_id
        )

        rows = conn.execute(
            """
            SELECT e.enrollment_id,
                   s.student_id,
                   s.full_name,
                   e.grade
            FROM Enrollments e
            JOIN Students s
              ON e.student_id = s.student_id
            WHERE e.course_id = ?
            """,
            (course_id,)
        ).fetchall()

        key = encryption.load_key()

        print("\n=== Course Grades ===")

        if not rows:
            print("No grades found.")
            return

        for enrollment_id, student_id, full_name, encrypted_grade in rows:
            grade = decrypt_grade(
                enrollment_id,
                encrypted_grade,
                key
            )

            print(
                f"Student {student_id} - "
                f"{full_name}: {grade}"
            )

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def update_course_grade(user):
    enrollment_id = prompt_id("Enrollment ID: ")
    new_grade = input("New grade: ").strip()

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "update_course_grade",
            connection=conn,
            enrollment_id=enrollment_id
        )

        key = encryption.load_key()

        encrypted_grade = encryption.encrypt_field(
            new_grade,
            key,
            f"enrollment:{enrollment_id}:grade"
        )

        conn.execute(
            """
            UPDATE Enrollments
            SET grade = ?
            WHERE enrollment_id = ?
            """,
            (encrypted_grade, enrollment_id)
        )

        conn.commit()

        print("\nGrade updated successfully.")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def view_course_tas(user):
    course_id = prompt_id("Course ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "view_course_tas",
            connection=conn,
            course_id=course_id
        )

        rows = conn.execute(
            """
            SELECT u.user_id, u.username
            FROM TAAssignments t
            JOIN Users u
              ON t.ta_user_id = u.user_id
            WHERE t.course_id = ?
            """,
            (course_id,)
        ).fetchall()

        print("\n=== Course Teaching Assistants ===")

        if not rows:
            print("No TAs assigned.")
            return

        for user_id, username in rows:
            print(f"User ID: {user_id} | {username}")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def assign_course_ta(user):
    course_id = prompt_id("Course ID: ")
    ta_user_id = prompt_id("TA User ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "assign_course_ta",
            connection=conn,
            course_id=course_id,
            ta_user_id=ta_user_id
        )

        conn.execute(
            """
            INSERT INTO TAAssignments
            (ta_user_id, course_id)
            VALUES (?, ?)
            """,
            (ta_user_id, course_id)
        )

        conn.commit()

        print("\nTA assigned successfully.")

    except PermissionError:
        print("\nAccess denied.")

    except sqlite3.IntegrityError:
        print("\nTA assignment could not be completed.")

    finally:
        conn.close()


def remove_course_ta(user):
    course_id = prompt_id("Course ID: ")
    ta_user_id = prompt_id("TA User ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "remove_course_ta",
            connection=conn,
            course_id=course_id,
            ta_user_id=ta_user_id
        )

        conn.execute(
            """
            DELETE FROM TAAssignments
            WHERE ta_user_id = ?
              AND course_id = ?
            """,
            (ta_user_id, course_id)
        )

        conn.commit()

        print("\nTA removed successfully.")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


# -------------------------------------------------
# REGISTRAR - STUDENTS
# -------------------------------------------------

def list_student_records(user):
    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "list_student_records",
            connection=conn
        )

        rows = conn.execute(
            """
            SELECT student_id, full_name
            FROM Students
            ORDER BY student_id
            """
        ).fetchall()

        print("\n=== Student Records ===")

        for student_id, full_name in rows:
            print(f"{student_id}. {full_name}")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def view_student_record(user):
    student_id = prompt_id("Student ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "view_student_records",
            connection=conn,
            student_id=student_id
        )

        row = conn.execute(
            """
            SELECT student_id, full_name, email, program
            FROM Students
            WHERE student_id = ?
            """,
            (student_id,)
        ).fetchone()

        if row is None:
            print("\nStudent not found.")
            return

        key = encryption.load_key()

        student = decrypt_student(
            row[0],
            row[1],
            row[2],
            row[3],
            key
        )

        print("\n=== Student Record ===")
        print(f"Student ID: {student['student_id']}")
        print(f"Name: {student['full_name']}")
        print(f"Email: {student['email']}")
        print(f"Program: {student['program']}")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def create_student_record(user):
    target_user_id = prompt_id("Existing User ID: ")
    full_name = input("Full name: ").strip()
    email = input("Email: ").strip()
    program = input("Program: ").strip()

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "create_student_record",
            connection=conn
        )

        key = encryption.load_key()

        # Temporary encrypted values are used inside the
        # uncommitted transaction until the student ID exists.
        temp_email = encryption.encrypt_field(
            email,
            key,
            "pending:email"
        )

        temp_program = encryption.encrypt_field(
            program,
            key,
            "pending:program"
        )

        cursor = conn.cursor()

        cursor.execute(
            """
            INSERT INTO Students
            (user_id, full_name, email, program)
            VALUES (?, ?, ?, ?)
            """,
            (
                target_user_id,
                full_name,
                temp_email,
                temp_program
            )
        )

        student_id = cursor.lastrowid

        encrypted_email = encryption.encrypt_field(
            email,
            key,
            f"students:{student_id}:email"
        )

        encrypted_program = encryption.encrypt_field(
            program,
            key,
            f"students:{student_id}:program"
        )

        cursor.execute(
            """
            UPDATE Students
            SET email = ?, program = ?
            WHERE student_id = ?
            """,
            (
                encrypted_email,
                encrypted_program,
                student_id
            )
        )

        conn.commit()

        print(
            f"\nStudent record created. "
            f"Student ID: {student_id}"
        )

    except PermissionError:
        conn.rollback()
        print("\nAccess denied.")

    except sqlite3.IntegrityError as error:
        conn.rollback()
        print(f"\nCould not create student record: {error}")

    finally:
        conn.close()


def update_student_record(user):
    student_id = prompt_id("Student ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "update_student_record",
            connection=conn,
            student_id=student_id
        )

        row = conn.execute(
            """
            SELECT full_name, email, program
            FROM Students
            WHERE student_id = ?
            """,
            (student_id,)
        ).fetchone()

        if row is None:
            print("\nStudent not found.")
            return

        key = encryption.load_key()

        current_email = encryption.decrypt_field(
            row[1],
            key,
            f"students:{student_id}:email"
        )

        current_program = encryption.decrypt_field(
            row[2],
            key,
            f"students:{student_id}:program"
        )

        print("Press Enter to keep the current value.")

        full_name = input(
            f"Full name [{row[0]}]: "
        ).strip() or row[0]

        email = input(
            f"Email [{current_email}]: "
        ).strip() or current_email

        program = input(
            f"Program [{current_program}]: "
        ).strip() or current_program

        encrypted_email = encryption.encrypt_field(
            email,
            key,
            f"students:{student_id}:email"
        )

        encrypted_program = encryption.encrypt_field(
            program,
            key,
            f"students:{student_id}:program"
        )

        conn.execute(
            """
            UPDATE Students
            SET full_name = ?,
                email = ?,
                program = ?
            WHERE student_id = ?
            """,
            (
                full_name,
                encrypted_email,
                encrypted_program,
                student_id
            )
        )

        conn.commit()

        print("\nStudent record updated.")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def delete_student_record(user):
    student_id = prompt_id("Student ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "delete_student_record",
            connection=conn,
            student_id=student_id
        )

        conn.execute(
            "DELETE FROM Students WHERE student_id = ?",
            (student_id,)
        )

        conn.commit()

        print("\nStudent record deleted.")

    except PermissionError:
        print("\nAccess denied.")

    except sqlite3.IntegrityError:
        conn.rollback()
        print(
            "\nStudent cannot be deleted while "
            "related records still exist."
        )

    finally:
        conn.close()


# -------------------------------------------------
# REGISTRAR - COURSES
# -------------------------------------------------

def view_course(user):
    course_id = prompt_id("Course ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "view_course",
            connection=conn,
            course_id=course_id
        )

        row = conn.execute(
            """
            SELECT course_code,
                   course_name,
                   instructor_user_id
            FROM Courses
            WHERE course_id = ?
            """,
            (course_id,)
        ).fetchone()

        if row is None:
            print("\nCourse not found.")
            return

        print("\n=== Course ===")
        print(f"Course ID: {course_id}")
        print(f"Code: {row[0]}")
        print(f"Name: {row[1]}")
        print(
            "Instructor User ID: "
            f"{row[2] if row[2] is not None else 'None'}"
        )

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def create_course(user):
    code = input("Course code: ").strip()
    name = input("Course name: ").strip()

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "create_course",
            connection=conn
        )

        cursor = conn.cursor()

        cursor.execute(
            """
            INSERT INTO Courses
            (course_code, course_name)
            VALUES (?, ?)
            """,
            (code, name)
        )

        conn.commit()

        print(
            f"\nCourse created. "
            f"Course ID: {cursor.lastrowid}"
        )

    except PermissionError:
        print("\nAccess denied.")

    except sqlite3.IntegrityError:
        conn.rollback()
        print("\nCourse code already exists.")

    finally:
        conn.close()


def update_course(user):
    course_id = prompt_id("Course ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "update_course",
            connection=conn,
            course_id=course_id
        )

        row = conn.execute(
            """
            SELECT course_code, course_name
            FROM Courses
            WHERE course_id = ?
            """,
            (course_id,)
        ).fetchone()

        if row is None:
            print("\nCourse not found.")
            return

        print("Press Enter to keep the current value.")

        code = input(
            f"Course code [{row[0]}]: "
        ).strip() or row[0]

        name = input(
            f"Course name [{row[1]}]: "
        ).strip() or row[1]

        conn.execute(
            """
            UPDATE Courses
            SET course_code = ?,
                course_name = ?
            WHERE course_id = ?
            """,
            (code, name, course_id)
        )

        conn.commit()

        print("\nCourse updated.")

    except PermissionError:
        print("\nAccess denied.")

    except sqlite3.IntegrityError:
        conn.rollback()
        print("\nCourse code already exists.")

    finally:
        conn.close()


def delete_course(user):
    course_id = prompt_id("Course ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "delete_course",
            connection=conn,
            course_id=course_id
        )

        conn.execute(
            "DELETE FROM Courses WHERE course_id = ?",
            (course_id,)
        )

        conn.commit()

        print("\nCourse deleted.")

    except PermissionError:
        print("\nAccess denied.")

    except sqlite3.IntegrityError:
        conn.rollback()
        print(
            "\nCourse cannot be deleted while "
            "related records still exist."
        )

    finally:
        conn.close()


def assign_instructor(user):
    course_id = prompt_id("Course ID: ")

    value = input(
        "Instructor User ID "
        "(leave blank to remove instructor): "
    ).strip()

    instructor_user_id = int(value) if value.isdigit() else None

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "assign_instructor",
            connection=conn,
            course_id=course_id,
            instructor_user_id=instructor_user_id
        )

        conn.execute(
            """
            UPDATE Courses
            SET instructor_user_id = ?
            WHERE course_id = ?
            """,
            (instructor_user_id, course_id)
        )

        conn.commit()

        print("\nInstructor assignment updated.")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


# -------------------------------------------------
# REGISTRAR - ENROLLMENTS / GRADES
# -------------------------------------------------

def view_enrollments(user):
    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "view_enrollments",
            connection=conn
        )

        rows = conn.execute(
            """
            SELECT e.enrollment_id,
                   e.student_id,
                   c.course_code
            FROM Enrollments e
            JOIN Courses c
              ON e.course_id = c.course_id
            ORDER BY e.enrollment_id
            """
        ).fetchall()

        print("\n=== Enrollments ===")

        for enrollment_id, student_id, code in rows:
            print(
                f"Enrollment {enrollment_id} | "
                f"Student {student_id} | {code}"
            )

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def view_enrollment(user):
    enrollment_id = prompt_id("Enrollment ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "view_enrollment",
            connection=conn,
            enrollment_id=enrollment_id
        )

        row = conn.execute(
            """
            SELECT e.student_id,
                   c.course_code,
                   c.course_name,
                   e.grade
            FROM Enrollments e
            JOIN Courses c
              ON e.course_id = c.course_id
            WHERE e.enrollment_id = ?
            """,
            (enrollment_id,)
        ).fetchone()

        if row is None:
            print("\nEnrollment not found.")
            return

        key = encryption.load_key()

        grade = decrypt_grade(
            enrollment_id,
            row[3],
            key
        )

        print("\n=== Enrollment ===")
        print(f"Enrollment ID: {enrollment_id}")
        print(f"Student ID: {row[0]}")
        print(f"Course: {row[1]} - {row[2]}")
        print(f"Grade: {grade}")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def add_enrollment(user):
    student_id = prompt_id("Student ID: ")
    course_id = prompt_id("Course ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "add_enrollment",
            connection=conn,
            student_id=student_id,
            course_id=course_id
        )

        cursor = conn.cursor()

        cursor.execute(
            """
            INSERT INTO Enrollments
            (student_id, course_id, grade)
            VALUES (?, ?, NULL)
            """,
            (student_id, course_id)
        )

        conn.commit()

        print(
            f"\nEnrollment created. "
            f"Enrollment ID: {cursor.lastrowid}"
        )

    except PermissionError:
        print("\nAccess denied.")

    except sqlite3.IntegrityError:
        conn.rollback()
        print(
            "\nEnrollment could not be created. "
            "The student may already be enrolled."
        )

    finally:
        conn.close()


def delete_enrollment(user):
    enrollment_id = prompt_id("Enrollment ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "delete_enrollment",
            connection=conn,
            enrollment_id=enrollment_id
        )

        conn.execute(
            """
            DELETE FROM Enrollments
            WHERE enrollment_id = ?
            """,
            (enrollment_id,)
        )

        conn.commit()

        print("\nEnrollment deleted.")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def view_all_grades(user):
    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "view_all_grades",
            connection=conn
        )

        rows = conn.execute(
            """
            SELECT e.enrollment_id,
                   s.student_id,
                   s.full_name,
                   c.course_code,
                   e.grade
            FROM Enrollments e
            JOIN Students s
              ON e.student_id = s.student_id
            JOIN Courses c
              ON e.course_id = c.course_id
            ORDER BY e.enrollment_id
            """
        ).fetchall()

        key = encryption.load_key()

        print("\n=== All Grades ===")

        for enrollment_id, student_id, name, code, encrypted_grade in rows:
            grade = decrypt_grade(
                enrollment_id,
                encrypted_grade,
                key
            )

            print(
                f"Enrollment {enrollment_id} | "
                f"Student {student_id} - {name} | "
                f"{code}: {grade}"
            )

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def view_grade(user):
    enrollment_id = prompt_id("Enrollment ID: ")

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "view_grade",
            connection=conn,
            enrollment_id=enrollment_id
        )

        row = conn.execute(
            """
            SELECT grade
            FROM Enrollments
            WHERE enrollment_id = ?
            """,
            (enrollment_id,)
        ).fetchone()

        if row is None:
            print("\nEnrollment not found.")
            return

        key = encryption.load_key()

        grade = decrypt_grade(
            enrollment_id,
            row[0],
            key
        )

        print(f"\nGrade: {grade}")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def update_grade(user):
    enrollment_id = prompt_id("Enrollment ID: ")
    new_grade = input(
        "New grade (leave blank to clear): "
    ).strip()

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "update_grade",
            connection=conn,
            enrollment_id=enrollment_id
        )

        if new_grade:
            key = encryption.load_key()

            encrypted_grade = encryption.encrypt_field(
                new_grade,
                key,
                f"enrollment:{enrollment_id}:grade"
            )
        else:
            encrypted_grade = None

        conn.execute(
            """
            UPDATE Enrollments
            SET grade = ?
            WHERE enrollment_id = ?
            """,
            (encrypted_grade, enrollment_id)
        )

        conn.commit()

        print("\nGrade updated.")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


# -------------------------------------------------
# SECURITY ADMINISTRATOR
# -------------------------------------------------

def list_users_for_roles(user):
    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "list_users_for_roles",
            connection=conn
        )

        rows = conn.execute(
            """
            SELECT user_id, username
            FROM Users
            ORDER BY user_id
            """
        ).fetchall()

        print("\n=== Users ===")

        for user_id, username in rows:
            print(f"{user_id}. {username}")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def view_role_assignments(user):
    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "view_role_assignments",
            connection=conn
        )

        rows = conn.execute(
            """
            SELECT u.user_id,
                   u.username,
                   r.role_name
            FROM UserRoles ur
            JOIN Users u
              ON ur.user_id = u.user_id
            JOIN Roles r
              ON ur.role_id = r.role_id
            ORDER BY u.user_id, r.role_name
            """
        ).fetchall()

        print("\n=== Role Assignments ===")

        for user_id, username, role_name in rows:
            print(
                f"User {user_id} - "
                f"{username}: {role_name}"
            )

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


def assign_role(user):
    target_user_id = prompt_id("Target User ID: ")
    role_name = input("Role name: ").strip()

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "assign_role",
            connection=conn,
            target_user_id=target_user_id,
            role_name=role_name
        )

        role = conn.execute(
            """
            SELECT role_id
            FROM Roles
            WHERE role_name = ?
            """,
            (role_name,)
        ).fetchone()

        if role is None:
            print("\nRole not found.")
            return

        conn.execute(
            """
            INSERT INTO UserRoles
            (user_id, role_id)
            VALUES (?, ?)
            """,
            (target_user_id, role[0])
        )

        conn.commit()

        print("\nRole assigned successfully.")

    except PermissionError:
        print("\nAccess denied.")

    except sqlite3.IntegrityError:
        conn.rollback()
        print("\nRole is already assigned.")

    finally:
        conn.close()


def revoke_role(user):
    target_user_id = prompt_id("Target User ID: ")
    role_name = input("Role name: ").strip()

    conn = database.get_connection()

    try:
        access_control.require_menu_action(
            user["user_id"],
            "revoke_role",
            connection=conn,
            target_user_id=target_user_id,
            role_name=role_name
        )

        role = conn.execute(
            """
            SELECT role_id
            FROM Roles
            WHERE role_name = ?
            """,
            (role_name,)
        ).fetchone()

        if role is None:
            print("\nRole not found.")
            return

        conn.execute(
            """
            DELETE FROM UserRoles
            WHERE user_id = ?
              AND role_id = ?
            """,
            (target_user_id, role[0])
        )

        conn.commit()

        print("\nRole revoked successfully.")

    except PermissionError:
        print("\nAccess denied.")

    finally:
        conn.close()


# -------------------------------------------------
# ACTION ROUTER
# -------------------------------------------------

ACTION_HANDLERS = {
    # Student
    "view_my_record": view_my_record,
    "view_my_enrollments": view_my_enrollments,
    "view_my_grades": view_my_grades,
    "browse_courses": browse_courses,
    "view_enrolled_course": view_enrolled_course,

    # Instructor / TA
    "view_assigned_course": view_assigned_course,
    "view_course_roster": view_course_roster,
    "view_student_in_course": view_student_in_course,
    "view_course_grades": view_course_grades,
    "update_course_grade": update_course_grade,
    "view_course_tas": view_course_tas,
    "assign_course_ta": assign_course_ta,
    "remove_course_ta": remove_course_ta,

    # Registrar
    "list_student_records": list_student_records,
    "view_student_records": view_student_record,
    "create_student_record": create_student_record,
    "update_student_record": update_student_record,
    "delete_student_record": delete_student_record,
    "view_course": view_course,
    "create_course": create_course,
    "update_course": update_course,
    "delete_course": delete_course,
    "assign_instructor": assign_instructor,
    "view_enrollments": view_enrollments,
    "view_enrollment": view_enrollment,
    "add_enrollment": add_enrollment,
    "delete_enrollment": delete_enrollment,
    "view_all_grades": view_all_grades,
    "view_grade": view_grade,
    "update_grade": update_grade,

    # Security Administrator
    "list_users_for_roles": list_users_for_roles,
    "view_role_assignments": view_role_assignments,
    "assign_role": assign_role,
    "revoke_role": revoke_role,
}


# -------------------------------------------------
# MAIN APPLICATION
# -------------------------------------------------

def main():
    database.create_tables()

    while True:
        user = login()

        if user is None:
            retry = input(
                "Try again? (y/n): "
            ).strip().lower()

            if retry != "y":
                break

            continue

        while True:
            action = show_menu(user)

            if action == "logout":
                print("\nLogged out.")
                break

            handler = ACTION_HANDLERS.get(action)

            if handler is None:
                print("\nThis action is not implemented.")
                continue

            try:
                handler(user)

            except Exception as error:
                print(
                    "\nOperation failed safely: "
                    f"{type(error).__name__}: {error}"
                )

    print("\nApplication closed.")


if __name__ == "__main__":
    main()