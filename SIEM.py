import re
import json
import sqlite3
import smtplib
from collections import defaultdict
from datetime import datetime, timedelta
from email.mime.text import MIMEText
EMAIL_CONFIG = {
    "SMTP_SERVER": "smtp.yandex.ru",  # Например, smtp.gmail.com или smtp.yandex.ru
    "SMTP_PORT": 465,                 # 587 (TLS) или 465 (SSL)
    "SENDER_EMAIL": "siem@yandex.ru",  # Email, с которого уходят алерты
    "SENDER_PASSWORD": "PASSWORD",       # Пароль приложения
    "RECIPIENT_EMAIL": "security@gmail.com"
}
DB_NAME = "siem_model.db"
def db_setup(conn):
    cursor = conn.cursor()
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS normalized_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        service TEXT,
        event_type TEXT,
        source_ip TEXT,
        username TEXT,
        status TEXT,
        status_code INTEGER,
        url_path TEXT,
        raw_log TEXT
    )
    ''')
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_timestamp TEXT,
        alert_title TEXT,
        severity TEXT,
        description TEXT,
        trigger_event_json TEXT
    )
    ''')
    conn.commit()
def insert_event(conn, event):
    cursor = conn.cursor()
    cursor.execute('''
    INSERT INTO normalized_events (timestamp, service, event_type, source_ip, username, status, status_code, url_path, raw_log)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        event.get('timestamp').isoformat(),
        event.get('service'),
        event.get('event_type'),
        event.get('source_ip'),
        event.get('username'),
        event.get('status'),
        event.get('status_code'),
        event.get('url_path'),
        event.get('raw_log')
    ))
    conn.commit()
def insert_incident(conn, alert):
    cursor = conn.cursor()
    trigger_event_str = json.dumps(alert['trigger_event'], default=str)
    cursor.execute('''
    INSERT INTO incidents (alert_timestamp, alert_title, severity, description, trigger_event_json)
    VALUES (?, ?, ?, ?, ?)
    ''', (
        datetime.now().isoformat(),
        alert['alert_title'],
        alert['severity'],
        alert['description'],
        trigger_event_str
    ))
    conn.commit()
def send_email_alert(alert):
    print(f"[+] Попытка отправки email-оповещения: {alert['alert_title']}...")
    try:
        msg = MIMEText(f"Обнаружен инцидент уровня: {alert['severity']}\n\n"
                       f"Описание: {alert['description']}\n\n"
                       f"Событие-триггер: {json.dumps(alert['trigger_event'], default=str)}")
        msg['Subject'] = f"[SIEM Model Alert] {alert['alert_title']}"
        msg['From'] = EMAIL_CONFIG["SENDER_EMAIL"]
        msg['To'] = EMAIL_CONFIG["RECIPIENT_EMAIL"]
        server = smtplib.SMTP(EMAIL_CONFIG["SMTP_SERVER"], EMAIL_CONFIG["SMTP_PORT"])
        server.starttls()
        server.login(EMAIL_CONFIG["SENDER_EMAIL"], EMAIL_CONFIG["SENDER_PASSWORD"])
        server.sendmail(EMAIL_CONFIG["SENDER_EMAIL"], [EMAIL_CONFIG["RECIPIENT_EMAIL"]], msg.as_string())
        server.quit()  
        print("[SUCCESS] Email-оповещение успешно отправлено.")    
    except Exception as e:
        print(f"[ERROR] Не удалось отправить email: {e}")
def normalize_log(raw_log_entry):
    sshd_regex = re.compile(
        r'(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+([\w\d\.-]+)\s+sshd\[\d+\]: Failed password for (?:invalid user\s+)?([\w\d_]+) from ([\d\.]+) port \d+'
    )
    nginx_regex = re.compile(
        r'([\d\.]+)\s+-\s+-\s+\[(.+?)\]\s+"GET (.*?) HTTP.*?"\s+(\d{3})\s+\d+'
    )
    match = sshd_regex.search(raw_log_entry)
    if match:
        raw_timestamp = match.group(1)
        current_year = datetime.now().year
        timestamp = datetime.strptime(f"{raw_timestamp} {current_year}", '%b %d %H:%M:%S %Y')
        return {
            "timestamp": timestamp, "source_host": match.group(2), "service": "sshd",
            "event_type": "FailedLogin", "username": match.group(3), "source_ip": match.group(4),
            "status": "failure", "raw_log": raw_log_entry
        }
    match = nginx_regex.search(raw_log_entry)
    if match:
        raw_timestamp = match.group(2).split(' ')[0]
        timestamp = datetime.strptime(raw_timestamp, '%d/%b/%Y:%H:%M:%S')
        return {
            "timestamp": timestamp, "source_ip": match.group(1), "service": "nginx",
            "event_type": "WebAppAccess", "url_path": match.group(3),
            "status_code": int(match.group(4)), "raw_log": raw_log_entry
        }
    return None
class CorrelationEngine:
    def __init__(self):
        self.failed_logins_tracker = defaultdict(list)
        self.BRUTEFORCE_THRESHOLD_COUNT = 5
        self.BRUTEFORCE_THRESHOLD_TIME = timedelta(minutes=1)
    def process_event(self, normalized_event):
        if not normalized_event:
            return None
        if normalized_event.get("service") == "sshd" and normalized_event.get("event_type") == "FailedLogin":
            ip = normalized_event["source_ip"]
            ts = normalized_event["timestamp"]
            self.failed_logins_tracker[ip].append(ts)
            current_time_window_start = ts - self.BRUTEFORCE_THRESHOLD_TIME
            self.failed_logins_tracker[ip] = [
                t for t in self.failed_logins_tracker[ip] if t >= current_time_window_start
            ]
            if len(self.failed_logins_tracker[ip]) >= self.BRUTEFORCE_THRESHOLD_COUNT:
                self.failed_logins_tracker[ip] = [] 
                return ("SSH Brute-Force Detected", 
                        f"Обнаружено {self.BRUTEFORCE_THRESHOLD_COUNT} неудачных попыток входа с IP {ip} за 1 минуту.", 
                        "High")
        if normalized_event.get("service") == "nginx" and normalized_event.get("status_code") == 404:
            if "admin" in normalized_event.get("url_path", "") or ".php" in normalized_event.get("url_path", ""):
                 return ("Web Scan Detected",
                         f"Попытка доступа к подозрительному URL {normalized_event['url_path']} с IP {normalized_event['source_ip']}",
                         "Medium")
        return None
def generate_alert(title, description, severity, related_event):
    return {
        "alert_id": f"ALERT-{datetime.now().strftime('%Y%m%d%H%M%S%f')}",
        "alert_title": title,
        "severity": severity,
        "description": description,
        "trigger_event": related_event
    }
def main_simulation(log_file_path, db_conn):
    print(f"\n--- Запуск модели SIEM для файла: {log_file_path} ---")
    engine = CorrelationEngine()  
    try:
        with open(log_file_path, 'r', encoding='utf-8') as f:
            for line in f:
                raw_log = line.strip()
                if not raw_log:
                    continue
                normalized_event = normalize_log(raw_log)
                if normalized_event:
                    insert_event(db_conn, normalized_event)
                    alert_data = engine.process_event(normalized_event)
                    if alert_data:
                        title, desc, severity = alert_data
                        alert = generate_alert(title, desc, severity, normalized_event)
                        print("\n" + "="*30)
                        print(f"[!!!] ОБНАРУЖЕН ИНЦИДЕНТ [!!!]")
                        print(f"Уровень: {alert['severity']} | {alert['alert_title']}")
                        print(f"Описание: {alert['description']}")
                        print("="*30 + "\n")
                        insert_incident(db_conn, alert)
                        send_email_alert(alert)
    except FileNotFoundError:
        print(f"[ОШИБКА] Файл логов не найден: {log_file_path}")
    except Exception as e:
        print(f"[КРИТИЧЕСКАЯ ОШИБКА] Во время обработки файла: {e}")
if __name__ == "__main__":
    test_log_ssh = "test_sshd_logs.txt"
    with open(test_log_ssh, "w", encoding="utf-8") as f:
        f.write("Oct 20 06:10:11 server sshd[1234]: Failed password for invalid user admin from 192.168.1.10 port 22\n")
        f.write("Oct 20 06:10:12 server sshd[1235]: Failed password for invalid user root from 192.168.1.10 port 22\n")
        f.write("Oct 20 06:10:15 server sshd[1236]: Failed password for user user from 192.168.1.10 port 22\n")
        f.write("Oct 20 06:10:20 server sshd[1237]: Failed password for user user from 10.0.0.1 port 22\n")
        f.write("Oct 20 06:10:25 server sshd[1238]: Failed password for invalid user admin from 192.168.1.10 port 22\n")
        f.write("Oct 20 06:10:30 server sshd[1239]: Failed password for invalid user support from 192.168.1.10 port 22\n")
    test_web_log = "test_nginx_logs.txt"
    with open(test_web_log, "w", encoding="utf-8") as f:
        f.write('10.0.0.5 - - [20/Oct/2025:05:30:00 +0000] "GET /index.html HTTP/1.1" 200 1234\n')
        f.write('10.0.0.5 - - [20/Oct/2025:05:30:01 +0000] "GET /admin.php HTTP/1.1" 404 153\n')
    try:
        conn = sqlite3.connect(DB_NAME)
        db_setup(conn)
        print(f"База данных '{DB_NAME}' инициализирована.")
        main_simulation(test_log_ssh, conn)
        main_simulation(test_web_log, conn)    
    except sqlite3.Error as e:
        print(f"[КРИТИЧЕСКАЯ ОШИБКА] Ошибка базы данных: {e}")
    finally:
        if 'conn' in locals() and conn:
            conn.close()
            print("\nСимуляция завершена. Соединение с БД закрыто.")