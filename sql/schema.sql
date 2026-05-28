USE university_auth_db;

CREATE TABLE students (
    student_id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(120) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('admin', 'faculty', 'student') DEFAULT 'student',
    status ENUM('active', 'blocked') DEFAULT 'active',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE login_records (
    login_id INT AUTO_INCREMENT PRIMARY KEY,
    student_id INT NULL,
    username_attempted VARCHAR(120),
    ip_address VARCHAR(50),
    login_status ENUM('SUCCESS', 'FAILED') NOT NULL,
    login_time DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (student_id) REFERENCES students(student_id)
);

CREATE TABLE blocked_users (
    block_id INT AUTO_INCREMENT PRIMARY KEY,
    student_id INT,
    block_reason VARCHAR(255),
    blocked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (student_id) REFERENCES students(student_id)
);

CREATE TABLE session_logs (
    session_id INT AUTO_INCREMENT PRIMARY KEY,
    student_id INT,
    login_time DATETIME,
    logout_time DATETIME,
    session_status ENUM('ACTIVE', 'LOGOUT', 'TIMEOUT') DEFAULT 'ACTIVE',
    ip_address VARCHAR(50),
    FOREIGN KEY (student_id) REFERENCES students(student_id)
);

CREATE TABLE suspicious_activity (
    suspicious_id INT AUTO_INCREMENT PRIMARY KEY,
    student_id INT NULL,
    username_attempted VARCHAR(120),
    ip_address VARCHAR(50),
    activity_type VARCHAR(100),
    description TEXT,
    activity_time DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (student_id) REFERENCES students(student_id)
);
