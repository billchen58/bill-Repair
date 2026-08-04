import hashlib
import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from urllib.parse import parse_qs, urlparse

from openpyxl import Workbook

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(ROOT_DIR, 'repair_records.db')
HOST = '127.0.0.1'
PORT = 6060
SESSION_COOKIE = 'repair_admin_session'
MAX_LOGIN_ATTEMPTS = 5
LOCK_MINUTES = 15

STATUS_OPTIONS = {'待處理', '處理中', '完成'}
ROLE_OPTIONS = {'admin', 'manager'}
SESSIONS = {}


def now_iso() -> str:
    return datetime.now().isoformat(timespec='seconds')


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def table_columns(conn, table_name):
    rows = conn.execute(f'PRAGMA table_info({table_name})').fetchall()
    return {row['name'] for row in rows}


def ensure_column(conn, table_name, column_name, definition):
    if column_name not in table_columns(conn, table_name):
        conn.execute(f'ALTER TABLE {table_name} ADD COLUMN {column_name} {definition}')


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    derived = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode('utf-8'), 120000)
    return f'{salt}${derived.hex()}'


def verify_password(password: str, hashed: str) -> bool:
    try:
        salt, expected = hashed.split('$', 1)
    except ValueError:
        return False
    return hash_password(password, salt).split('$', 1)[1] == expected


def init_db():
    with get_connection() as conn:
        conn.execute(
            '''
            CREATE TABLE IF NOT EXISTS repair_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                department TEXT NOT NULL,
                name TEXT NOT NULL,
                content TEXT NOT NULL,
                remark TEXT NOT NULL DEFAULT '',
                repair_date TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            '''
        )
        conn.execute(
            '''
            CREATE TABLE IF NOT EXISTS admin_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'admin',
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            '''
        )
        conn.execute(
            '''
            CREATE TABLE IF NOT EXISTS password_reset_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                username_snapshot TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                requested_at TEXT NOT NULL,
                processed_at TEXT,
                processed_by INTEGER,
                FOREIGN KEY(user_id) REFERENCES admin_users(id)
            )
            '''
        )

        ensure_column(conn, 'admin_users', 'role', "TEXT NOT NULL DEFAULT 'admin'")
        ensure_column(conn, 'admin_users', 'failed_attempts', 'INTEGER NOT NULL DEFAULT 0')
        ensure_column(conn, 'admin_users', 'locked_until', 'TEXT')
        ensure_column(conn, 'repair_records', 'remark', "TEXT NOT NULL DEFAULT ''")

        now = now_iso()
        existing = conn.execute('SELECT id FROM admin_users WHERE username = ?', ('admin',)).fetchone()
        if existing is None:
            conn.execute(
                '''
                INSERT INTO admin_users (username, password_hash, role, failed_attempts, locked_until, created_at, updated_at)
                VALUES (?, ?, ?, 0, NULL, ?, ?)
                ''',
                ('admin', hash_password('admin'), 'admin', now, now),
            )
        conn.commit()


def normalize_text(value, max_length=None):
    text = (value or '').strip()
    if max_length is not None:
        text = text[:max_length]
    return text


def parse_iso_datetime(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def format_lock_time(value):
    dt = parse_iso_datetime(value)
    if not dt:
        return value or '-'
    return dt.strftime('%Y-%m-%d %H:%M:%S')


def validate_record(payload, require_status=True):
    department = normalize_text(payload.get('department'), 30)
    name = normalize_text(payload.get('name'), 30)
    content = normalize_text(payload.get('content'), 500)
    repair_date = normalize_text(payload.get('repairDate'), 20)
    raw_status = normalize_text(payload.get('status'), 20)
    status = raw_status or '待處理'

    if not department or not name or not content or not repair_date:
        return None, '請完整填寫登錄部門、登錄姓名、登錄日期與修繕內容。'
    if require_status and not raw_status:
        return None, '請完整填寫維修狀態。'
    if status not in STATUS_OPTIONS:
        return None, '維修狀態不正確。'
    try:
        datetime.strptime(repair_date, '%Y-%m-%d')
    except ValueError:
        return None, '登錄日期格式需為 YYYY-MM-DD。'

    return {
        'department': department,
        'name': name,
        'content': content,
        'repair_date': repair_date,
        'status': status,
    }, None


def validate_admin_user(payload, updating=False):
    username = normalize_text(payload.get('username'), 30)
    password = normalize_text(payload.get('password'), 50)
    role = normalize_text(payload.get('role') or 'manager', 20).lower()

    if not username:
        return None, '請輸入帳號。'
    if not updating and not password:
        return None, '請輸入密碼。'
    if password and len(password) < 4:
        return None, '密碼至少需要 4 個字元。'
    if role not in ROLE_OPTIONS:
        return None, '角色設定不正確。'
    return {'username': username, 'password': password, 'role': role}, None


def validate_status_update(payload):
    status = normalize_text(payload.get('status'), 20)
    remark = normalize_text(payload.get('remark'), 500)
    if not status:
        return None, '請完整填寫維修狀態。'
    if status not in STATUS_OPTIONS:
        return None, '維修狀態不正確。'
    return {'status': status, 'remark': remark}, None


def is_super_admin(user):
    return bool(user) and (user.get('role') == 'admin' or user.get('username') == 'admin')


def admin_row_to_dict(row):
    return {
        'id': row['id'],
        'username': row['username'],
        'role': row['role'],
        'failedAttempts': row['failed_attempts'],
        'lockedUntil': row['locked_until'],
        'createdAt': row['created_at'],
        'updatedAt': row['updated_at'],
    }


def row_to_dict(row):
    return {
        'id': row['id'],
        'department': row['department'],
        'name': row['name'],
        'content': row['content'],
        'remark': row['remark'],
        'repairDate': row['repair_date'],
        'status': row['status'],
        'createdAt': row['created_at'],
        'updatedAt': row['updated_at'],
    }


def fetch_all_records():
    with get_connection() as conn:
        rows = conn.execute(
            '''
            SELECT id, department, name, content, remark, repair_date, status, created_at, updated_at
            FROM repair_records
            ORDER BY repair_date DESC, created_at DESC, id DESC
            '''
        ).fetchall()
    return [row_to_dict(row) for row in rows]


def fetch_records_by_lookup(repair_date='', repair_date_end='', department='', name='', page=1, page_size=1):
    page = max(1, int(page or 1))
    page_size = max(1, int(page_size or 1))
    offset = (page - 1) * page_size
    clauses = []
    params = []
    if repair_date:
        clauses.append('repair_date >= ?')
        params.append(repair_date)
    if repair_date_end:
        clauses.append('repair_date <= ?')
        params.append(repair_date_end)
    if department:
        clauses.append('department = ?')
        params.append(department)
    if name:
        clauses.append('name = ?')
        params.append(name)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ''
    with get_connection() as conn:
        total = conn.execute(
            f'''
            SELECT COUNT(*)
            FROM repair_records
            {where_sql}
            ''',
            params,
        ).fetchone()[0]
        rows = conn.execute(
            f'''
            SELECT id, department, name, content, remark, repair_date, status, created_at, updated_at
            FROM repair_records
            {where_sql}
            ORDER BY repair_date DESC, created_at DESC, id DESC
            LIMIT ? OFFSET ?
            ''',
            [*params, page_size, offset],
        ).fetchall()
    return {
        'records': [row_to_dict(row) for row in rows],
        'page': page,
        'pageSize': page_size,
        'total': total,
        'totalPages': max(1, (total + page_size - 1) // page_size) if total else 0,
    }


def create_record(payload):
    now = now_iso()
    with get_connection() as conn:
        cursor = conn.execute(
            '''
            INSERT INTO repair_records (department, name, content, remark, repair_date, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''',
            (payload['department'], payload['name'], payload['content'], '', payload['repair_date'], payload['status'], now, now),
        )
        conn.commit()
        row = conn.execute(
            '''
            SELECT id, department, name, content, remark, repair_date, status, created_at, updated_at
            FROM repair_records WHERE id = ?
            ''',
            (cursor.lastrowid,),
        ).fetchone()
    return row_to_dict(row)


def update_record(record_id, payload):
    now = now_iso()
    with get_connection() as conn:
        cursor = conn.execute(
            '''
            UPDATE repair_records
            SET status = ?, remark = ?, updated_at = ?
            WHERE id = ?
            ''',
            (payload['status'], payload['remark'], now, record_id),
        )
        conn.commit()
        if cursor.rowcount == 0:
            return None
        row = conn.execute(
            '''
            SELECT id, department, name, content, remark, repair_date, status, created_at, updated_at
            FROM repair_records WHERE id = ?
            ''',
            (record_id,),
        ).fetchone()
    return row_to_dict(row)


def delete_record(record_id):
    with get_connection() as conn:
        cursor = conn.execute('DELETE FROM repair_records WHERE id = ?', (record_id,))
        conn.commit()
        return cursor.rowcount > 0


def fetch_admin_user_by_username(username):
    with get_connection() as conn:
        row = conn.execute(
            '''
            SELECT id, username, password_hash, role, failed_attempts, locked_until, created_at, updated_at
            FROM admin_users WHERE username = ?
            ''',
            (username,),
        ).fetchone()
    return row


def reset_login_failures(user_id):
    now = now_iso()
    with get_connection() as conn:
        conn.execute(
            'UPDATE admin_users SET failed_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?',
            (now, user_id),
        )
        conn.commit()


def register_login_failure(row):
    current_attempts = int(row['failed_attempts'] or 0) + 1
    now = datetime.now()
    lock_until = None
    message = f'帳號或密碼錯誤，剩餘可嘗試 {max(MAX_LOGIN_ATTEMPTS - current_attempts, 0)} 次。'
    status_code = 401

    if current_attempts >= MAX_LOGIN_ATTEMPTS:
        lock_until = (now + timedelta(minutes=LOCK_MINUTES)).isoformat(timespec='seconds')
        current_attempts = 0
        status_code = 429
        message = f'登入失敗次數過多，帳號已鎖定至 {format_lock_time(lock_until)}。'

    with get_connection() as conn:
        conn.execute(
            'UPDATE admin_users SET failed_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?',
            (current_attempts, lock_until, now.isoformat(timespec='seconds'), row['id']),
        )
        conn.commit()

    return {'message': message, 'status': status_code}


def authenticate_admin(username, password):
    row = fetch_admin_user_by_username(username)
    if row is None:
        return {'ok': False, 'status': 401, 'message': '帳號或密碼錯誤。'}

    locked_until = parse_iso_datetime(row['locked_until'])
    if locked_until and locked_until > datetime.now():
        return {
            'ok': False,
            'status': 429,
            'message': f'帳號已鎖定至 {format_lock_time(row["locked_until"])}，請稍後再試。',
        }
    if locked_until and locked_until <= datetime.now():
        reset_login_failures(row['id'])
        row = fetch_admin_user_by_username(username)

    if not verify_password(password, row['password_hash']):
        failure = register_login_failure(row)
        return {'ok': False, 'status': failure['status'], 'message': failure['message']}

    reset_login_failures(row['id'])
    refreshed = fetch_admin_user_by_username(username)
    return {'ok': True, 'user': admin_row_to_dict(refreshed)}


def fetch_admin_users():
    with get_connection() as conn:
        rows = conn.execute(
            '''
            SELECT id, username, role, failed_attempts, locked_until, created_at, updated_at
            FROM admin_users ORDER BY role DESC, id ASC
            '''
        ).fetchall()
    return [admin_row_to_dict(row) for row in rows]


def count_admins(conn):
    row = conn.execute("SELECT COUNT(*) AS total FROM admin_users WHERE role = 'admin'").fetchone()
    return int(row['total'])


def create_admin_user(payload):
    now = now_iso()
    with get_connection() as conn:
        cursor = conn.execute(
            '''
            INSERT INTO admin_users (username, password_hash, role, failed_attempts, locked_until, created_at, updated_at)
            VALUES (?, ?, ?, 0, NULL, ?, ?)
            ''',
            (payload['username'], hash_password(payload['password']), payload['role'], now, now),
        )
        conn.commit()
        row = conn.execute(
            '''
            SELECT id, username, role, failed_attempts, locked_until, created_at, updated_at
            FROM admin_users WHERE id = ?
            ''',
            (cursor.lastrowid,),
        ).fetchone()
    return admin_row_to_dict(row)


def invalidate_sessions_for_user(user_id, replacement_user=None):
    for session_id, user in list(SESSIONS.items()):
        if user.get('id') == user_id:
            if replacement_user is None:
                SESSIONS.pop(session_id, None)
            else:
                SESSIONS[session_id] = replacement_user.copy()


def update_admin_user(user_id, payload):
    now = now_iso()
    with get_connection() as conn:
        existing = conn.execute(
            '''
            SELECT id, username, role, failed_attempts, locked_until, created_at, updated_at
            FROM admin_users WHERE id = ?
            ''',
            (user_id,),
        ).fetchone()
        if existing is None:
            return None
        if existing['role'] == 'admin' and payload['role'] != 'admin' and count_admins(conn) <= 1:
            raise ValueError('至少要保留一個 admin 帳號。')

        if payload['password']:
            conn.execute(
                '''
                UPDATE admin_users
                SET username = ?, password_hash = ?, role = ?, failed_attempts = 0, locked_until = NULL, updated_at = ?
                WHERE id = ?
                ''',
                (payload['username'], hash_password(payload['password']), payload['role'], now, user_id),
            )
        else:
            conn.execute(
                '''
                UPDATE admin_users
                SET username = ?, role = ?, updated_at = ?
                WHERE id = ?
                ''',
                (payload['username'], payload['role'], now, user_id),
            )
        conn.commit()
        row = conn.execute(
            '''
            SELECT id, username, role, failed_attempts, locked_until, created_at, updated_at
            FROM admin_users WHERE id = ?
            ''',
            (user_id,),
        ).fetchone()
    user = admin_row_to_dict(row)
    invalidate_sessions_for_user(user_id, user)
    return user


def delete_admin_user(user_id):
    with get_connection() as conn:
        existing = conn.execute(
            '''
            SELECT id, username, role, failed_attempts, locked_until, created_at, updated_at
            FROM admin_users WHERE id = ?
            ''',
            (user_id,),
        ).fetchone()
        if existing is None:
            return None
        if existing['role'] == 'admin' and count_admins(conn) <= 1:
            raise ValueError('至少要保留一個 admin 帳號。')
        conn.execute('DELETE FROM admin_users WHERE id = ?', (user_id,))
        conn.commit()
    invalidate_sessions_for_user(user_id)
    return admin_row_to_dict(existing)
def build_excel_workbook(records):
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = '修繕紀錄'
    headers = ['編號', '登錄部門', '登錄姓名', '登錄日期', '維修狀態', '修繕內容', '建立時間', '更新時間']
    sheet.append(headers)

    for record in records:
        sheet.append([
            record['id'], record['department'], record['name'], record['repairDate'],
            record['status'], record['content'], record['createdAt'], record['updatedAt'],
        ])

    widths = {'A': 10, 'B': 14, 'C': 16, 'D': 14, 'E': 14, 'F': 48, 'G': 22, 'H': 22}
    for col, width in widths.items():
        sheet.column_dimensions[col].width = width

    output = BytesIO()
    workbook.save(output)
    return output.getvalue()


class RepairHandler(BaseHTTPRequestHandler):
    server_version = 'RepairServer/1.2'

    def do_OPTIONS(self):
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == '/api/records/query':
            repair_date = normalize_text(parse_qs(parsed.query).get('repairDate', [''])[0], 20)
            repair_date_end = normalize_text(parse_qs(parsed.query).get('repairDateEnd', [''])[0], 20)
            department = normalize_text(parse_qs(parsed.query).get('department', [''])[0], 30)
            name = normalize_text(parse_qs(parsed.query).get('name', [''])[0], 30)
            page_raw = parse_qs(parsed.query).get('page', ['1'])[0]
            if not repair_date and not repair_date_end and not department and not name:
                self._json_response(400, {'message': '請至少輸入日期範圍、登錄部門、登錄姓名其中一項後再查詢。'})
                return
            try:
                page = max(1, int(page_raw))
            except ValueError:
                self._json_response(400, {'message': '查詢頁碼格式錯誤。'})
                return
            self._json_response(200, fetch_records_by_lookup(repair_date, repair_date_end, department, name, page=page, page_size=1))
            return

        if path == '/api/records':
            if not self._require_auth_json():
                return
            self._json_response(200, {'records': fetch_all_records()})
            return

        if path == '/api/export':
            if not self._require_auth_json():
                return
            records = fetch_all_records()
            payload = build_excel_workbook(records)
            filename = f"repair-records-{datetime.now().strftime('%Y%m%d-%H%M%S')}.xlsx"
            self.send_response(200)
            self._send_cors_headers()
            self.send_header('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
            self.send_header('Content-Disposition', f'attachment; filename="{filename}"')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        if path == '/api/admin-users':
            current_user = self._require_admin_json()
            if not current_user:
                return
            self._json_response(200, {'users': fetch_admin_users(), 'currentUser': current_user})
            return

        if path == '/api/me':
            current_user = self._require_auth_json()
            if not current_user:
                return
            self._json_response(200, {'user': current_user})
            return

        if path == '/' or path == '/index.html':
            self._serve_file('index.html', 'text/html; charset=utf-8')
            return

        if path == '/admin/accounts' or path == '/admin/accounts.html':
            current_user = self._get_session_user()
            if current_user is None:
                self._serve_file('login.html', 'text/html; charset=utf-8')
            elif not is_super_admin(current_user):
                self._serve_file('admin.html', 'text/html; charset=utf-8')
            else:
                self._serve_file('admin_accounts.html', 'text/html; charset=utf-8')
            return

        if path == '/admin' or path == '/admin.html':
            if self._get_session_user() is None:
                self._serve_file('login.html', 'text/html; charset=utf-8')
            else:
                self._serve_file('admin.html', 'text/html; charset=utf-8')
            return

        self._send_not_found()

    def do_POST(self):
        path = urlparse(self.path).path

        if path == '/api/records':
            payload = self._read_json()
            if payload is None:
                self._json_response(400, {'message': '請提供正確的 JSON 內容。'})
                return
            valid, error = validate_record(payload, require_status=False)
            if error:
                self._json_response(400, {'message': error})
                return
            record = create_record(valid)
            self._json_response(201, {'message': '修繕登錄已成功新增。', 'record': record})
            return

        if path == '/api/login':
            payload = self._read_json()
            if payload is None:
                self._json_response(400, {'message': '請提供正確的 JSON 內容。'})
                return
            username = normalize_text(payload.get('username'), 30)
            password = normalize_text(payload.get('password'), 50)
            result = authenticate_admin(username, password)
            if not result['ok']:
                self._json_response(result['status'], {'message': result['message']})
                return
            session_id = secrets.token_urlsafe(24)
            SESSIONS[session_id] = result['user']
            self._json_response(200, {'message': '登入成功。', 'user': result['user']}, cookie_value=session_id)
            return

        if path == '/api/logout':
            self._clear_session_cookie()
            self._json_response(200, {'message': '已登出。'}, cookie_value='')
            return

        if path == '/api/admin-users/delete':
            if not self._require_admin_json():
                return
            payload = self._read_json()
            if payload is None:
                self._json_response(400, {'message': '請提供正確的 JSON 內容。'})
                return
            try:
                user_id = int(payload.get('id'))
            except (TypeError, ValueError):
                self._json_response(400, {'message': '帳號編號格式錯誤。'})
                return
            try:
                user = delete_admin_user(user_id)
            except ValueError as exc:
                self._json_response(400, {'message': str(exc)})
                return
            if user is None:
                self._json_response(404, {'message': '找不到要刪除的帳號。'})
                return
            self._json_response(200, {'message': '帳號已刪除。'})
            return

        if path == '/api/admin-users':
            if not self._require_admin_json():
                return
            payload = self._read_json()
            if payload is None:
                self._json_response(400, {'message': '請提供正確的 JSON 內容。'})
                return
            valid, error = validate_admin_user(payload, updating=False)
            if error:
                self._json_response(400, {'message': error})
                return
            try:
                user = create_admin_user(valid)
            except sqlite3.IntegrityError:
                self._json_response(400, {'message': '帳號已存在，請更換其他帳號。'})
                return
            self._json_response(201, {'message': '管理帳號已新增。', 'user': user})
            return

        self._send_not_found()

    def do_PUT(self):
        parts = urlparse(self.path).path.strip('/').split('/')

        if len(parts) == 3 and parts[:2] == ['api', 'records']:
            if not self._require_auth_json():
                return
            try:
                record_id = int(parts[2])
            except ValueError:
                self._json_response(400, {'message': '紀錄編號格式錯誤。'})
                return
            payload = self._read_json()
            if payload is None:
                self._json_response(400, {'message': '請提供正確的 JSON 內容。'})
                return
            valid, error = validate_status_update(payload)
            if error:
                self._json_response(400, {'message': error})
                return
            record = update_record(record_id, valid)
            if record is None:
                self._json_response(404, {'message': '找不到要更新的紀錄。'})
                return
            self._json_response(200, {'message': '維修狀態已更新。', 'record': record})
            return

        if len(parts) == 3 and parts[:2] == ['api', 'admin-users']:
            current_user = self._require_admin_json()
            if not current_user:
                return
            try:
                user_id = int(parts[2])
            except ValueError:
                self._json_response(400, {'message': '帳號編號格式錯誤。'})
                return
            payload = self._read_json()
            if payload is None:
                self._json_response(400, {'message': '請提供正確的 JSON 內容。'})
                return
            valid, error = validate_admin_user(payload, updating=True)
            if error:
                self._json_response(400, {'message': error})
                return
            try:
                user = update_admin_user(user_id, valid)
            except sqlite3.IntegrityError:
                self._json_response(400, {'message': '帳號已存在，請更換其他帳號。'})
                return
            except ValueError as exc:
                self._json_response(400, {'message': str(exc)})
                return
            if user is None:
                self._json_response(404, {'message': '找不到要更新的帳號。'})
                return
            self._json_response(200, {'message': '帳號密碼已更新。', 'user': user})
            return

        self._send_not_found()

    def do_DELETE(self):
        parts = urlparse(self.path).path.strip('/').split('/')

        if len(parts) == 3 and parts[:2] == ['api', 'records']:
            if not self._require_auth_json():
                return
            try:
                record_id = int(parts[2])
            except ValueError:
                self._json_response(400, {'message': '紀錄編號格式錯誤。'})
                return
            if not delete_record(record_id):
                self._json_response(404, {'message': '找不到要刪除的紀錄。'})
                return
            self._json_response(200, {'message': '修繕紀錄已刪除。'})
            return

        if '/api/admin-users/' in self.path:
            current_user = self._require_admin_json()
            if not current_user:
                return
            try:
                user_id = int(urlparse(self.path).path.rstrip('/').split('/')[-1])
            except ValueError:
                self._json_response(400, {'message': '帳號編號格式錯誤。'})
                return
            try:
                user = delete_admin_user(user_id)
            except ValueError as exc:
                self._json_response(400, {'message': str(exc)})
                return
            if user is None:
                self._json_response(404, {'message': '找不到要刪除的帳號。'})
                return
            self._json_response(200, {'message': '帳號已刪除。'})
            return

        self._send_not_found()

    def _serve_file(self, filename, content_type):
        path = os.path.join(ROOT_DIR, filename)
        if not os.path.exists(path):
            self._send_not_found()
            return
        with open(path, 'rb') as file:
            payload = file.read()
        self.send_response(200)
        self._send_cors_headers()
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _read_json(self):
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            return None
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode('utf-8'))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None

    def _get_session_user(self):
        raw_cookie = self.headers.get('Cookie')
        if not raw_cookie:
            return None
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
        except cookies.CookieError:
            return None
        morsel = jar.get(SESSION_COOKIE)
        if morsel is None:
            return None
        return SESSIONS.get(morsel.value)

    def _require_auth_json(self):
        user = self._get_session_user()
        if user is None:
            self._json_response(401, {'message': '請先登入後台帳號。'})
            return None
        return user

    def _require_admin_json(self):
        user = self._require_auth_json()
        if user is None:
            return None
        if not is_super_admin(user):
            self._json_response(403, {'message': '只有 admin 可執行此操作。'})
            return None
        return user

    def _json_response(self, status_code, payload, cookie_value=None):
        body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        self.send_response(status_code)
        self._send_cors_headers()
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        if cookie_value is not None:
            if cookie_value:
                self.send_header('Set-Cookie', f'{SESSION_COOKIE}={cookie_value}; Path=/; HttpOnly; SameSite=Lax')
            else:
                self.send_header('Set-Cookie', f'{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _clear_session_cookie(self):
        raw_cookie = self.headers.get('Cookie')
        if not raw_cookie:
            return
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
        except cookies.CookieError:
            return
        morsel = jar.get(SESSION_COOKIE)
        if morsel is not None:
            SESSIONS.pop(morsel.value, None)

    def _send_not_found(self):
        self._json_response(404, {'message': '找不到資源。'})

    def _send_cors_headers(self):
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')

    def log_message(self, format, *args):
        return


if __name__ == '__main__':
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), RepairHandler)
    print(f'修繕管理系統已啟動：http://{HOST}:{PORT}')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
