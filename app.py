import hashlib
import re
import mysql.connector
from datetime import datetime


DB_CONFIG = {
    "host": "localhost",
    "user": "auth_user",
    "password": "Auth@12345",
    "database": "university_auth_db"
}


def get_connection():
    return mysql.connector.connect(**DB_CONFIG)


def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def validate_email(email):
    pattern = r"^[a-zA-Z0-9_.]+@university\.edu$"
    return re.match(pattern, email) is not None


def validate_password(password):
    return (
        len(password) >= 8
        and re.search(r"[A-Z]", password)
        and re.search(r"[a-z]", password)
        and re.search(r"[0-9]", password)
        and re.search(r"[@#$%^&+=!]", password)
    )


def register_student():
    name = input("Enter student name: ")
    email = input("Enter university email: ")
    password = input("Enter password: ")
    role = input("Enter role [admin/faculty/student]: ").lower()

    if role not in ["admin", "faculty", "student"]:
        role = "student"

    if not validate_email(email):
        print("Invalid email format. Use name@university.edu")
        return

    if not validate_password(password):
        print("Weak password.")
        return

    conn = get_connection()
    cursor = conn.cursor()

    try:
        query = """
        INSERT INTO students (name, email, password_hash, role)
        VALUES (%s, %s, %s, %s)
        """
        cursor.execute(query, (name, email, hash_password(password), role))
        conn.commit()
        print("Student registered successfully.")

    except mysql.connector.Error as error:
        conn.rollback()
        print("Database error:", error)

    finally:
        cursor.close()
        conn.close()


def login_student():
    email = input("Enter email: ")
    password = input("Enter password: ")
    ip_address = input("Enter IP address: ")

    conn = get_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("SELECT * FROM students WHERE email = %s", (email,))
        student = cursor.fetchone()

        if not student:
            cursor.execute("""
                INSERT INTO login_records (student_id, username_attempted, ip_address, login_status)
                VALUES (%s, %s, %s, %s)
            """, (None, email, ip_address, "FAILED"))

            cursor.execute("""
                INSERT INTO suspicious_activity
                (student_id, username_attempted, ip_address, activity_type, description)
                VALUES (%s, %s, %s, %s, %s)
            """, (None, email, ip_address, "UNKNOWN_USER", "Login attempt using unknown username"))

            conn.commit()
            print("User not found.")
            return

        student_id = student["student_id"]

        if student["status"] == "blocked":
            cursor.execute("""
                INSERT INTO login_records (student_id, username_attempted, ip_address, login_status)
                VALUES (%s, %s, %s, %s)
            """, (student_id, email, ip_address, "FAILED"))

            cursor.execute("""
                INSERT INTO suspicious_activity
                (student_id, username_attempted, ip_address, activity_type, description)
                VALUES (%s, %s, %s, %s, %s)
            """, (student_id, email, ip_address, "BLOCKED_LOGIN_ATTEMPT", "Blocked user attempted login"))

            conn.commit()
            print("Account is blocked.")
            return

        if student["password_hash"] == hash_password(password):
            cursor.execute("""
                INSERT INTO login_records (student_id, username_attempted, ip_address, login_status)
                VALUES (%s, %s, %s, %s)
            """, (student_id, email, ip_address, "SUCCESS"))

            cursor.execute("""
                INSERT INTO session_logs (student_id, login_time, session_status, ip_address)
                VALUES (%s, %s, %s, %s)
            """, (student_id, datetime.now(), "ACTIVE", ip_address))

            conn.commit()
            print("Login successful. Session started.")

        else:
            cursor.execute("""
                INSERT INTO login_records (student_id, username_attempted, ip_address, login_status)
                VALUES (%s, %s, %s, %s)
            """, (student_id, email, ip_address, "FAILED"))

            cursor.execute("""
                SELECT COUNT(*) AS failed_count
                FROM login_records
                WHERE student_id = %s AND login_status = 'FAILED'
            """, (student_id,))

            failed_count = cursor.fetchone()["failed_count"]

            if failed_count >= 3:
                cursor.execute("""
                    UPDATE students
                    SET status = 'blocked'
                    WHERE student_id = %s
                """, (student_id,))

                cursor.execute("""
                    INSERT INTO blocked_users (student_id, block_reason)
                    VALUES (%s, %s)
                """, (student_id, "Brute-force activity detected"))

                cursor.execute("""
                    INSERT INTO suspicious_activity
                    (student_id, username_attempted, ip_address, activity_type, description)
                    VALUES (%s, %s, %s, %s, %s)
                """, (student_id, email, ip_address, "BRUTE_FORCE", "Account blocked after repeated failures"))

                print("Account blocked after 3 failed attempts.")
            else:
                print("Invalid password.")

            conn.commit()

    except mysql.connector.Error as error:
        conn.rollback()
        print("Database error:", error)

    finally:
        cursor.close()
        conn.close()


def logout_session():
    email = input("Enter email: ")

    conn = get_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("SELECT student_id FROM students WHERE email = %s", (email,))
        student = cursor.fetchone()

        if not student:
            print("Student not found.")
            return

        cursor.execute("""
            UPDATE session_logs
            SET logout_time = %s, session_status = 'LOGOUT'
            WHERE student_id = %s AND session_status = 'ACTIVE'
            ORDER BY session_id DESC
            LIMIT 1
        """, (datetime.now(), student["student_id"]))

        conn.commit()
        print("Logout recorded successfully.")

    except mysql.connector.Error as error:
        conn.rollback()
        print("Database error:", error)

    finally:
        cursor.close()
        conn.close()


def login_history_report():
    conn = get_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT 
                s.name,
                s.email,
                l.ip_address,
                l.login_status,
                l.login_time
            FROM login_records l
            LEFT JOIN students s ON l.student_id = s.student_id
            ORDER BY l.login_time DESC
        """)

        records = cursor.fetchall()

        print("\nLogin History Report")
        print("-" * 80)

        for row in records:
            print(row)

    except mysql.connector.Error as error:
        print("Database error:", error)

    finally:
        cursor.close()
        conn.close()


def delete_student():
    email = input("Enter email to delete: ")

    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute("SELECT student_id FROM students WHERE email = %s", (email,))
        result = cursor.fetchone()

        if not result:
            print("Student not found.")
            return

        student_id = result[0]

        cursor.execute("DELETE FROM suspicious_activity WHERE student_id = %s", (student_id,))
        cursor.execute("DELETE FROM session_logs WHERE student_id = %s", (student_id,))
        cursor.execute("DELETE FROM blocked_users WHERE student_id = %s", (student_id,))
        cursor.execute("DELETE FROM login_records WHERE student_id = %s", (student_id,))
        cursor.execute("DELETE FROM students WHERE student_id = %s", (student_id,))

        conn.commit()
        print("Student deleted successfully.")

    except mysql.connector.Error as error:
        conn.rollback()
        print("Database error:", error)

    finally:
        cursor.close()
        conn.close()


def main():
    while True:
        print("\nSecure University Authentication Database System")
        print("1. Register Student")
        print("2. Login Student")
        print("3. Logout Session")
        print("4. Login History Report")
        print("5. Delete Student")
        print("6. Exit")

        choice = input("Enter choice: ")

        if choice == "1":
            register_student()
        elif choice == "2":
            login_student()
        elif choice == "3":
            logout_session()
        elif choice == "4":
            login_history_report()
        elif choice == "5":
            delete_student()
        elif choice == "6":
            print("System closed.")
            break
        else:
            print("Invalid choice.")


if __name__ == "__main__":
    main()
