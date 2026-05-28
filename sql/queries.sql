USE university_auth_db;

-- 1. Students with failed login attempts from more than one IP
SELECT s.email, COUNT(DISTINCT l.ip_address) AS failed_ip_count
FROM students s
JOIN login_records l ON s.student_id = l.student_id
WHERE l.login_status = 'FAILED'
GROUP BY s.email
HAVING failed_ip_count > 1;

-- 2. IPs that attempted login into more than three different accounts
SELECT ip_address, COUNT(DISTINCT username_attempted) AS account_count
FROM login_records
GROUP BY ip_address
HAVING account_count > 3;

-- 3. Students whose failed count is greater than successful count
SELECT s.email,
SUM(l.login_status = 'FAILED') AS failed_count,
SUM(l.login_status = 'SUCCESS') AS success_count
FROM students s
JOIN login_records l ON s.student_id = l.student_id
GROUP BY s.email
HAVING failed_count > success_count;

-- 4. Students who logged in successfully after 3 or more failed attempts
SELECT DISTINCT s.email
FROM students s
JOIN login_records success_log ON s.student_id = success_log.student_id
WHERE success_log.login_status = 'SUCCESS'
AND (
    SELECT COUNT(*)
    FROM login_records failed_log
    WHERE failed_log.student_id = s.student_id
    AND failed_log.login_status = 'FAILED'
    AND failed_log.login_time < success_log.login_time
) >= 3;

-- 5. Blocked users with login attempts after blocking
SELECT s.email, l.login_time, b.blocked_at
FROM students s
JOIN blocked_users b ON s.student_id = b.student_id
JOIN login_records l ON s.student_id = l.student_id
WHERE l.login_time > b.blocked_at;

-- 6. Students who have not logged in during last 30 days
SELECT s.email, MAX(l.login_time) AS last_login
FROM students s
LEFT JOIN login_records l ON s.student_id = l.student_id
GROUP BY s.email
HAVING last_login IS NULL OR last_login < NOW() - INTERVAL 30 DAY;

-- 7. Top five students with highest login attempts
SELECT s.email, COUNT(l.login_id) AS total_attempts
FROM students s
JOIN login_records l ON s.student_id = l.student_id
GROUP BY s.email
ORDER BY total_attempts DESC
LIMIT 5;

-- 8. Hour with maximum failed login attempts
SELECT HOUR(login_time) AS login_hour, COUNT(*) AS failed_count
FROM login_records
WHERE login_status = 'FAILED'
GROUP BY login_hour
ORDER BY failed_count DESC
LIMIT 1;

-- 9. IPs responsible for failed logins across multiple dates
SELECT ip_address, COUNT(DISTINCT DATE(login_time)) AS active_dates
FROM login_records
WHERE login_status = 'FAILED'
GROUP BY ip_address
HAVING active_dates > 1;

-- 10. Students with more than five login attempts within ten minutes
SELECT s.email, COUNT(*) AS attempts
FROM students s
JOIN login_records l ON s.student_id = l.student_id
WHERE l.login_time >= NOW() - INTERVAL 10 MINUTE
GROUP BY s.email
HAVING attempts > 5;

-- 11. Accounts accessed from both normal and suspicious IPs
SELECT DISTINCT s.email
FROM students s
JOIN login_records l ON s.student_id = l.student_id
WHERE l.ip_address IN (SELECT ip_address FROM suspicious_activity)
AND s.student_id IN (
    SELECT student_id FROM login_records
    WHERE ip_address NOT IN (SELECT ip_address FROM suspicious_activity)
);

-- 12. Successful login from IP previously marked suspicious
SELECT s.email, l.ip_address, l.login_time
FROM students s
JOIN login_records l ON s.student_id = l.student_id
WHERE l.login_status = 'SUCCESS'
AND l.ip_address IN (
    SELECT ip_address FROM suspicious_activity
    WHERE activity_time < l.login_time
);

-- 13. Blocked users whose reason is brute-force
SELECT s.email, b.block_reason, b.blocked_at
FROM students s
JOIN blocked_users b ON s.student_id = b.student_id
WHERE b.block_reason LIKE '%brute%';

-- 14. Sessions exceeding allowed session limit
SELECT s.email, TIMESTAMPDIFF(MINUTE, sl.login_time, sl.logout_time) AS duration_minutes
FROM students s
JOIN session_logs sl ON s.student_id = sl.student_id
WHERE TIMESTAMPDIFF(MINUTE, sl.login_time, sl.logout_time) > 15;

-- 15. Students with sessions expired more than twice in one day
SELECT s.email, DATE(sl.login_time) AS session_date, COUNT(*) AS timeout_count
FROM students s
JOIN session_logs sl ON s.student_id = sl.student_id
WHERE sl.session_status = 'TIMEOUT'
GROUP BY s.email, session_date
HAVING timeout_count > 2;

-- 16. Usernames in login records but not student master table
SELECT DISTINCT username_attempted
FROM login_records
WHERE username_attempted NOT IN (SELECT email FROM students);

-- 17. Duplicate email IDs
SELECT email, COUNT(*) AS duplicate_count
FROM students
GROUP BY email
HAVING duplicate_count > 1;

-- 18. Students changed from active to blocked after repeated failures
SELECT s.email, b.blocked_at
FROM students s
JOIN blocked_users b ON s.student_id = b.student_id
WHERE s.status = 'blocked';

-- 19. Risk score per student
SELECT 
s.email,
COUNT(CASE WHEN l.login_status = 'FAILED' THEN 1 END) * 2
+ COUNT(sa.suspicious_id) * 5
+ CASE WHEN s.status = 'blocked' THEN 10 ELSE 0 END AS risk_score
FROM students s
LEFT JOIN login_records l ON s.student_id = l.student_id
LEFT JOIN suspicious_activity sa ON s.student_id = sa.student_id
GROUP BY s.email, s.status
ORDER BY risk_score DESC;

-- 20. Rank IPs based on failed attempts and suspicious events
SELECT 
l.ip_address,
COUNT(CASE WHEN l.login_status = 'FAILED' THEN 1 END) AS failed_attempts,
COUNT(sa.suspicious_id) AS suspicious_events,
RANK() OVER (
    ORDER BY COUNT(CASE WHEN l.login_status = 'FAILED' THEN 1 END) + COUNT(sa.suspicious_id) DESC
) AS ip_rank
FROM login_records l
LEFT JOIN suspicious_activity sa ON l.ip_address = sa.ip_address
GROUP BY l.ip_address;

-- 21. Login activity outside working hours
SELECT s.email, l.login_time
FROM students s
JOIN login_records l ON s.student_id = l.student_id
WHERE HOUR(l.login_time) < 8 OR HOUR(l.login_time) > 20;

-- 22. IPs generating failed logins and suspicious activity
SELECT DISTINCT l.ip_address
FROM login_records l
JOIN suspicious_activity sa ON l.ip_address = sa.ip_address
WHERE l.login_status = 'FAILED';

-- 23. Successful login but no active session
SELECT s.email, l.login_time
FROM students s
JOIN login_records l ON s.student_id = l.student_id
LEFT JOIN session_logs sl 
ON s.student_id = sl.student_id 
AND sl.login_time >= l.login_time
WHERE l.login_status = 'SUCCESS'
AND sl.session_id IS NULL;

-- 24. Sessions where logout time earlier than login time
SELECT s.email, sl.login_time, sl.logout_time
FROM students s
JOIN session_logs sl ON s.student_id = sl.student_id
WHERE sl.logout_time < sl.login_time;

-- 25. Students with multiple active sessions
SELECT s.email, COUNT(*) AS active_sessions
FROM students s
JOIN session_logs sl ON s.student_id = sl.student_id
WHERE sl.session_status = 'ACTIVE'
GROUP BY s.email
HAVING active_sessions > 1;

-- 26. Students logged in from more than 3 unique IPs in one day
SELECT s.email, DATE(l.login_time) AS login_date, COUNT(DISTINCT l.ip_address) AS unique_ips
FROM students s
JOIN login_records l ON s.student_id = l.student_id
GROUP BY s.email, login_date
HAVING unique_ips > 3;

-- 27. Brute-force pattern: same IP repeatedly targets same username
SELECT username_attempted, ip_address, COUNT(*) AS failed_count
FROM login_records
WHERE login_status = 'FAILED'
GROUP BY username_attempted, ip_address
HAVING failed_count >= 3;

-- 28. Suspicious activities within 5 minutes of failed login
SELECT s.email, l.login_time, sa.activity_time, sa.activity_type
FROM students s
JOIN login_records l ON s.student_id = l.student_id
JOIN suspicious_activity sa ON s.student_id = sa.student_id
WHERE l.login_status = 'FAILED'
AND ABS(TIMESTAMPDIFF(MINUTE, l.login_time, sa.activity_time)) <= 5;

-- 29. Users blocked within one hour of first failed login
SELECT s.email, MIN(l.login_time) AS first_failed, b.blocked_at
FROM students s
JOIN login_records l ON s.student_id = l.student_id
JOIN blocked_users b ON s.student_id = b.student_id
WHERE l.login_status = 'FAILED'
GROUP BY s.email, b.blocked_at
HAVING TIMESTAMPDIFF(MINUTE, first_failed, b.blocked_at) <= 60;

-- 30. Complete authentication audit report
SELECT 
s.email,
COUNT(l.login_id) AS total_attempts,
SUM(l.login_status = 'SUCCESS') AS successful_logins,
SUM(l.login_status = 'FAILED') AS failed_logins,
COUNT(sa.suspicious_id) AS suspicious_events,
s.status AS blocked_status,
MAX(CASE WHEN l.login_status = 'SUCCESS' THEN l.login_time END) AS last_login_time
FROM students s
LEFT JOIN login_records l ON s.student_id = l.student_id
LEFT JOIN suspicious_activity sa ON s.student_id = sa.student_id
GROUP BY s.email, s.status
ORDER BY total_attempts DESC;
