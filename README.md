# Secure University Authentication Database System

A Python and MariaDB/MySQL-based secure university authentication database system that extends Day 1 and Day 2 secure login case studies into a complete relational database-driven backend application.

This project demonstrates SQL query processing, database design, Python–database connectivity, CRUD operations, secure query execution, transaction rollback, audit logging, role-based access concepts, and forensic-style authentication analytics.

---

# Features

- Student authentication database
- Secure password hashing using SHA-256
- Python–MariaDB/MySQL connectivity
- User registration
- Login validation
- Password verification
- Failed login attempt tracking
- Automatic account blocking
- Session logging
- Suspicious activity recording
- Login history report generation
- CRUD operations
- SQL JOIN queries
- GROUP BY, ORDER BY, COUNT, MAX, AVG queries
- Parameterized queries
- SQL injection prevention
- Transaction rollback
- Exception handling
- Role-based access support

---

# Technologies Used

- Python 3
- MariaDB / MySQL
- SQL
- mysql-connector-python
- hashlib
- datetime
- re

---

# Database Tables

- students
- login_records
- blocked_users
- session_logs
- suspicious_activity

---

# Project Structure

```text
secure-auth-db-system/
│
├── app.py
├── requirements.txt
├── README.md
│
├── sql/
│   ├── schema.sql
│   ├── queries.sql
│   └── sample_data.sql
│
└── reports/
```

---

# Run on Kali Linux

```bash
sudo apt update

sudo apt install mariadb-server mariadb-client python3 python3-pip python3-venv -y

sudo systemctl start mariadb

sudo systemctl enable mariadb

sudo mysql_secure_installation
```

---

# Create Database User

```bash
sudo mysql -u root -p
```

```sql
CREATE DATABASE university_auth_db;

CREATE USER 'auth_user'@'localhost' IDENTIFIED BY 'Auth@12345';

GRANT ALL PRIVILEGES ON university_auth_db.* TO 'auth_user'@'localhost';

FLUSH PRIVILEGES;

EXIT;
```

---

# Clone Repository

```bash
git clone https://github.com/code-with-nc/secure-auth-db-system.git

cd secure-auth-db-system
```

---

# Install Python Requirements

```bash
python3 -m venv venv

source venv/bin/activate

pip install -r requirements.txt
```

---

# Import Database Schema

```bash
mysql -u auth_user -p < sql/schema.sql
```

---

# Run Application

```bash
python3 app.py
```

---

# Run SQL Query Report

```bash
mysql -u auth_user -p university_auth_db < sql/queries.sql
```

---

# SQL Injection Testing

This project prevents SQL injection by using parameterized queries.

Test payloads:

```text
' OR '1'='1
```

```text
admin@university.edu' --
```

```text
anything' OR 1=1 --
```

Expected output:

```text
User not found.
```

The application remains safe because queries are executed like this:

```python
cursor.execute("SELECT * FROM students WHERE email = %s", (email,))
```

---

# Security Observations

- Passwords are stored as SHA-256 hashes.
- Parameterized queries prevent SQL injection.
- Failed login attempts are stored in the database.
- Blocked users are maintained in a separate table.
- Suspicious activities are recorded for audit.
- Session records support forensic investigation.
- Transaction rollback protects database consistency.
- Role field supports Admin, Faculty, and Student access levels.

---

# Expected Deliverables

- Database schema
- SQL scripts
- Python backend
- Login database
- Security validation report
- SQL injection testing report
- Authentication audit report

---

# GitHub Push Commands

```bash
git init

git add .

git commit -m "Add secure university authentication database system"

git branch -M main

git remote add origin https://github.com/code-with-nc/secure-auth-db-system.git

git push -u origin main
```

---

# Future Enhancements

- Flask web dashboard
- bcrypt / Argon2 password hashing
- Admin analytics dashboard
- IP geolocation monitoring
- Docker Compose with MariaDB
- REST API integration
- JWT authentication
- Real-time suspicious login alerting
