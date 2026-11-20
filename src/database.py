import sqlite3
import encryption as enc

DB_NAME = "university.db"


def get_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def create_tables():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS Users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS Students (
            student_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL,
            program TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES Users(user_id)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS Courses (
            course_id INTEGER PRIMARY KEY AUTOINCREMENT,
            course_code TEXT UNIQUE NOT NULL,
            course_name TEXT NOT NULL,
            instructor_user_id INTEGER,
            FOREIGN KEY (instructor_user_id) REFERENCES Users(user_id)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS Enrollments (
            enrollment_id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            course_id INTEGER NOT NULL,
            grade TEXT,
            FOREIGN KEY (student_id) REFERENCES Students(student_id),
            FOREIGN KEY (course_id) REFERENCES Courses(course_id)
        )
    """)

    cursor.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        idx_unique_student_course
        ON Enrollments(student_id, course_id)
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS Roles (
            role_id INTEGER PRIMARY KEY AUTOINCREMENT,
            role_name TEXT UNIQUE NOT NULL,
            parent_role_id INTEGER,
            FOREIGN KEY (parent_role_id) REFERENCES Roles(role_id)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS UserRoles (
            user_role_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            role_id INTEGER NOT NULL,
            FOREIGN KEY (user_id) REFERENCES Users(user_id),
            FOREIGN KEY (role_id) REFERENCES Roles(role_id)
        )
    """)

    cursor.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        idx_unique_user_role
        ON UserRoles(user_id, role_id)
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS TAAssignments (
            ta_user_id INTEGER NOT NULL,
            course_id INTEGER NOT NULL,
            PRIMARY KEY (ta_user_id, course_id),
            FOREIGN KEY (ta_user_id) REFERENCES Users(user_id),
            FOREIGN KEY (course_id) REFERENCES Courses(course_id)
        )
    """)

    conn.commit()
    conn.close()

def insert_sample_data():
    conn = get_connection()
    cursor = conn.cursor()
    key = enc.load_key()

    # Add users
    cursor.execute(
        "INSERT OR IGNORE INTO Users (user_id, username, password_hash) VALUES (?, ?, ?)",
        (1, "student1", "placeholder_hash")
    )

    cursor.execute(
        "INSERT OR IGNORE INTO Users (user_id, username, password_hash) VALUES (?, ?, ?)",
        (2, "instructor1", "placeholder_hash")
    )

    cursor.execute(
        "INSERT OR IGNORE INTO Users (user_id, username, password_hash) VALUES (?, ?, ?)",
        (3, "registrar1", "placeholder_hash")
    )

    cursor.execute(
        "INSERT OR IGNORE INTO Users (user_id, username, password_hash) VALUES (?, ?, ?)",
        (4, "secadmin1", "placeholder_hash")
    )

    # Add roles
    cursor.execute(
        "INSERT OR IGNORE INTO Roles (role_id, role_name, parent_role_id) VALUES (?, ?, ?)",
        (1, "Student", None)
    )

    cursor.execute(
        "INSERT OR IGNORE INTO Roles (role_id, role_name, parent_role_id) VALUES (?, ?, ?)",
        (2, "Instructor", None)
    )

    cursor.execute(
        "INSERT OR IGNORE INTO Roles (role_id, role_name, parent_role_id) VALUES (?, ?, ?)",
        (3, "Registrar", None)
    )

    cursor.execute(
        "INSERT OR IGNORE INTO Roles (role_id, role_name, parent_role_id) VALUES (?, ?, ?)",
        (4, "Security Administrator", None)
    )

    cursor.execute("""
        INSERT OR IGNORE INTO Roles (role_name, parent_role_id)
        SELECT 'Teaching Assistant', role_id
        FROM Roles WHERE role_name = 'Student'
    """)

    cursor.execute("""
        UPDATE Roles SET parent_role_id = NULL
        WHERE role_name IN (
            'Student', 'Instructor', 'Registrar', 'Security Administrator'
        )
    """)

    cursor.execute("""
        UPDATE Roles
        SET parent_role_id = (
            SELECT role_id FROM Roles WHERE role_name = 'Student'
        )
        WHERE role_name = 'Teaching Assistant'
    """)

    # Assign roles
    cursor.execute(
        "INSERT OR IGNORE INTO UserRoles (user_role_id, user_id, role_id) VALUES (?, ?, ?)",
        (1, 1, 1)
    )

    cursor.execute(
        "INSERT OR IGNORE INTO UserRoles (user_role_id, user_id, role_id) VALUES (?, ?, ?)",
        (2, 2, 2)
    )

    cursor.execute(
        "INSERT OR IGNORE INTO UserRoles (user_role_id, user_id, role_id) VALUES (?, ?, ?)",
        (3, 3, 3)
    )

    cursor.execute(
        "INSERT OR IGNORE INTO UserRoles (user_role_id, user_id, role_id) VALUES (?, ?, ?)",
        (4, 4, 4)
    )

    # Add student profile
    student_id = 1
    cursor.execute(
            """
            INSERT OR IGNORE INTO Students
            (student_id, user_id, full_name, email, program)
            VALUES (?, ?, ?, ?, ?)
            """,
            (student_id, 1,"sample student", 
             enc.encrypt_field("student1@university.ca", key, f"students:{student_id}:email"), 
             enc.encrypt_field("Computer Science", key, f"students:{student_id}:program"))
        )

    # Add course
    cursor.execute(
        """
        INSERT OR IGNORE INTO Courses
        (course_id, course_code, course_name, instructor_user_id)
        VALUES (?, ?, ?, ?)
        """,
        (1, "CS2413", "Information Security", 2)
    )

    # Add enrollment
    enrollment_id = 1
    cursor.execute(
        """
        INSERT OR IGNORE INTO Enrollments
        (enrollment_id, student_id, course_id, grade)
        VALUES (?, ?, ?, ?)
        """,
        (enrollment_id, 1, 1, enc.encrypt_field("A", key, f"enrollment:{enrollment_id}:grade"))

    )

    conn.commit()
    conn.close()

def view_sample_data():
    conn = get_connection()
    cursor = conn.cursor()
    key = enc.load_key()

    print("\nUSERS")
    for row in cursor.execute("SELECT * FROM Users"):
        print(row)

    print("\nSTUDENTS")
    for row in cursor.execute("SELECT * FROM Students"):
        student_id, user_id, full_name, email, program = row
               
        email = enc.decrypt_field(
            email, key, f"students:{student_id}:email"
        )
       
        program = enc.decrypt_field(
           program, key, f"students:{student_id}:program"
       )
       
        print(student_id, user_id, full_name, email, program)

    print("\nCOURSES")
    for row in cursor.execute("SELECT * FROM Courses"):
        print(row)

    print("\nENROLLMENTS")
    for row in cursor.execute("SELECT * FROM Enrollments"):
        enrollment_id, student_id, course_id, grade = row
        grade = enc.decrypt_field(
           grade, key, f"enrollment:{enrollment_id}:grade"
       )
        print(enrollment_id, student_id, course_id, grade)

    print("\nROLES")
    for row in cursor.execute("SELECT * FROM Roles"):
        print(row)

    print("\nUSER ROLES")
    for row in cursor.execute("SELECT * FROM UserRoles"):
        print(row)

    conn.close()

if __name__ == "__main__":
    create_tables()
    insert_sample_data()
    view_sample_data()
    print("\nDatabase setup completed successfully.")