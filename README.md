# Secure University Database

## CS2413 Information Security Final Project

This project implements a simulated secure university database management system using Python and SQLite.

The main security objectives are:

- **Authorization** — users should only access records and actions permitted by their role and context.
- **Confidentiality** — sensitive information stored in the database should remain unreadable without the encryption key.

Authentication is also included as supporting security.

---

## Main Security Features

### Authentication

User passwords are protected using **Argon2id password hashing**.

The application verifies a user's username and password before loading their assigned roles and permissions.

### Role-Based Access Control

The system implements RBAC1-style access control with the following roles:

- Student
- Teaching Assistant
- Instructor
- Registrar
- Security Administrator

Teaching Assistants inherit Student permissions.

Instructor, Registrar, and Security Administrator roles remain independent.

Contextual checks are also used so that role membership alone is not enough to access every record.

Examples include:

- Students can view only their own records and grades.
- Teaching Assistants can access only courses to which they are assigned.
- Instructors can access students and grades only within courses they teach.
- Registrars manage academic records.
- Security Administrators manage user roles but do not receive academic-record access.

---

## Encryption

Sensitive database fields are protected using **AES-256-GCM authenticated encryption**.

The following fields are encrypted:

- Student email
- Student program
- Enrollment grade

Each encryption operation uses:

- a 256-bit AES key
- a fresh random 12-byte nonce
- Additional Authenticated Data (AAD)

The AAD binds ciphertext to its intended database record and field.

Example:

```text
students:1:email
```

This helps prevent encrypted values from being moved between records or fields without detection.

The encryption key is stored separately from the SQLite database in:

```text
Project_keys/secret.key
```

The key file and database files are excluded from Git.

---

## Technologies

- Python
- SQLite
- `argon2-cffi`
- `cryptography`
- AES-256-GCM
- Argon2id

---

## Project Structure

```text
Secure-University-Database/
│
├── src/
│   ├── app.py
│   ├── auth.py
│   ├── access_control.py
│   ├── database.py
│   ├── encryption.py
│   └── setup_sample_accounts.py
│
├── experiments/
│   ├── testcases.md
│   └── results.md
│
├── docs/
│
├── screenshots/
│
├── simple_security_tests_refactored.py
├── requirements.txt
├── .gitignore
└── README.md
```

---

## Installation

Clone the repository and move into the project directory.

Install the required dependencies:

```bash
py -m pip install -r requirements.txt
```

On systems where `python` points to the correct Python installation, this can also be run as:

```bash
python -m pip install -r requirements.txt
```

---

## Database Setup

Create the SQLite database and insert the sample data:

```bash
py src/database.py
```

This creates the required tables, roles, sample users, student record, course, enrollment, and encrypted sample data.

---

## Configure Sample Account Passwords

The sample users are initially created with placeholder password hashes.

Run:

```bash
py src/setup_sample_accounts.py
```

The script securely hashes the passwords using Argon2id.

The sample usernames are:

```text
student1
instructor1
registrar1
secadmin1
```

For demonstration purposes, each user can be assigned a test password when the setup script is run.

Passwords should not be stored directly in the repository.

---

## Run the Application

Start the integrated application with:

```bash
py src/app.py
```

The application will request a username and password.

After successful authentication, the available menu options are generated dynamically according to the user's permissions.

---

## Example Role Capabilities

### Student

A Student can:

- view their own student record
- view their enrollments
- view their grades
- browse courses
- view courses in which they are enrolled

### Teaching Assistant

A Teaching Assistant receives Student permissions and can also:

- view assigned courses
- view assigned-course rosters
- view students in assigned courses
- view grades within assigned courses

Teaching Assistants cannot update grades.

### Instructor

An Instructor can:

- view assigned courses
- view course rosters
- view students in courses they teach
- view course grades
- update grades in courses they teach
- manage Teaching Assistant assignments for their courses

### Registrar

A Registrar can manage:

- student records
- courses
- instructor assignments
- enrollments
- grades

### Security Administrator

A Security Administrator can:

- list user accounts
- view role assignments
- assign roles
- revoke roles

The Security Administrator does not automatically receive access to academic records.

---

## Security Testing

The project includes an automated security test runner:

```bash
py simple_security_tests_refactored.py
```

The current test suite contains **30 security checks**.

The tests cover:

- successful and failed authentication
- Student ownership restrictions
- Instructor assigned and unassigned course access
- Teaching Assistant inherited permissions
- Teaching Assistant grade-update restrictions
- Registrar permissions
- Security Administrator role restrictions
- AES-GCM encryption and decryption
- encrypted database values
- ciphertext tampering detection
- incorrect AAD/context rejection
- persistent key loading
- SQLite foreign-key enforcement
- duplicate role-assignment prevention

The current recorded result is:

```text
30/30 checks passed
```

Detailed test cases are available in:

```text
experiments/testcases.md
```

Recorded results are available in:

```text
experiments/results.md
```

---

## Security Design

The security flow is:

```text
User Login
    ↓
Argon2id Authentication
    ↓
User Roles Retrieved
    ↓
RBAC1 Permission Check
    ↓
Contextual Resource Check
    ↓
Authorized Database Operation
    ↓
AES-GCM Decryption or Encryption When Required
```

Sensitive information is decrypted only when required for an authorized application operation.

When sensitive data such as a grade is updated, the new value is encrypted before being stored in SQLite.

---

## Security Limitations

This project is a simulated academic system and has several limitations.

- The encryption key is stored locally rather than in a dedicated key-management service.
- Loss of the encryption key would make protected information unrecoverable.
- Full names and several relational database fields remain unencrypted.
- Searching encrypted fields directly using their plaintext values is not supported.
- RBAC permissions are defined in application code.
- The implemented hierarchy supports one parent role per role.
- A production deployment would require stronger key management, logging, backup procedures, monitoring, and deployment security.

---

## Project Purpose

The project demonstrates how authentication, hierarchical role-based authorization, contextual access checks, and authenticated encryption can be combined to protect a university student-record database.

The implementation focuses on controlling who may access academic information and protecting selected sensitive fields if the SQLite database file is obtained outside the application.