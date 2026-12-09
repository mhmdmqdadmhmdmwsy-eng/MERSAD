"""
database.py - طبقة قاعدة البيانات (SQLite) والتحقق من المدخلات

المسؤوليات:
  * إنشاء قاعدة البيانات والجداول (وإعادة إنشائها إذا فُقد الملف أو تلف).
  * حفظ الإعدادات والأجهزة ونتائج الفحص والأحداث.
  * التحقق من صحة عناوين IPv4 وبقية المدخلات.

لا يستورد هذا الملف Flask، فيمكن استخدامه من محرك المراقبة والواجهة معاً.
"""

import ipaddress
import re
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta

import config


# ====================================================================== الأخطاء
class ValidationError(ValueError):
    """مدخل غير صالح. الرسالة بالعربية وجاهزة للعرض للمستخدم."""


class NotFoundError(LookupError):
    """العنصر المطلوب غير موجود."""


# ====================================================================== المخطط
SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- حالة الراوتر واختبار الإنترنت (صفّان ثابتان: router و internet)
CREATE TABLE IF NOT EXISTS system_targets (
    key          TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    ip           TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'unknown',
    response_ms  REAL,
    last_success TEXT,
    last_check   TEXT
);

CREATE TABLE IF NOT EXISTS devices (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,
    ip           TEXT NOT NULL UNIQUE,
    device_type  TEXT NOT NULL DEFAULT 'other',
    status       TEXT NOT NULL DEFAULT 'unknown',
    response_ms  REAL,
    last_success TEXT,
    last_check   TEXT,
    created_at   TEXT NOT NULL
);

-- سجل كل عملية فحص (اسم الهدف وعنوانه محفوظان حتى بعد حذف الجهاز)
CREATE TABLE IF NOT EXISTS checks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    target_key  TEXT NOT NULL,
    target_name TEXT NOT NULL,
    ip          TEXT NOT NULL,
    online      INTEGER NOT NULL,
    response_ms REAL
);
CREATE INDEX IF NOT EXISTS idx_checks_target ON checks (target_key, id);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    level       TEXT NOT NULL,
    message     TEXT NOT NULL,
    target_name TEXT NOT NULL DEFAULT '',
    ip          TEXT NOT NULL DEFAULT ''
);
"""

_schema_lock = threading.Lock()


def now_str() -> str:
    """الوقت المحلي الحالي بصيغة ISO (مثال: 2026-11-23T21:30:05)."""
    return datetime.now().isoformat(timespec="seconds")


# ====================================================================== الاتصال
def _create_schema() -> None:
    """ينشئ مجلد data وملف القاعدة والجداول والقيم الافتراضية (آمن عند التكرار)."""
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(config.DB_PATH, timeout=10)
    try:
        conn.execute("PRAGMA journal_mode=WAL")  # يسمح بالقراءة أثناء الكتابة
        conn.executescript(SCHEMA)
        for key, value in config.DEFAULT_SETTINGS.items():
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (key, str(value)),
            )
        conn.execute(
            "INSERT OR IGNORE INTO system_targets (key, name, ip) "
            "SELECT 'router', 'الراوتر', value FROM settings WHERE key = 'router_ip'"
        )
        conn.execute(
            "INSERT OR IGNORE INTO system_targets (key, name, ip) "
            "SELECT 'internet', 'اختبار الإنترنت', value FROM settings "
            "WHERE key = 'internet_test_ip'"
        )
        conn.commit()
    finally:
        conn.close()


def init_db():
    """
    يجهّز قاعدة البيانات. إذا كان الملف تالفاً يُنقل إلى اسم احتياطي
    وتُنشأ قاعدة جديدة. يعيد مسار النسخة التالفة إن حدث ذلك، وإلا None.
    """
    with _schema_lock:
        backup = None
        if config.DB_PATH.exists():
            healthy = False
            try:
                conn = sqlite3.connect(config.DB_PATH, timeout=10)
                try:
                    row = conn.execute("PRAGMA quick_check").fetchone()
                    healthy = bool(row) and row[0] == "ok"
                finally:
                    conn.close()
            except sqlite3.DatabaseError:
                healthy = False
            if not healthy:
                stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
                backup = config.DB_PATH.with_name(f"mersad.corrupt-{stamp}.db")
                config.DB_PATH.replace(backup)
                for suffix in ("-wal", "-shm"):
                    config.DB_PATH.with_name(config.DB_PATH.name + suffix).unlink(
                        missing_ok=True
                    )
        _create_schema()
        return backup


def get_connection() -> sqlite3.Connection:
    """اتصال جديد بالقاعدة. إذا حُذف الملف أثناء التشغيل يُعاد إنشاؤه تلقائياً."""
    if not config.DB_PATH.exists():
        with _schema_lock:
            if not config.DB_PATH.exists():
                _create_schema()
    conn = sqlite3.connect(config.DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


@contextmanager
def db():
    """سياق يفتح اتصالاً ويحفظ التغييرات عند النجاح ويتراجع عند الخطأ."""
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ====================================================================== التحقق من المدخلات
_IPV4_PATTERN = re.compile(r"[0-9]{1,3}(\.[0-9]{1,3}){3}")


def validate_ipv4(value, label: str = "عنوان IP") -> str:
    """
    يتحقق من أن القيمة عنوان IPv4 صحيح قابل للفحص ويعيده منظّفاً.
    يرفض: النص الفارغ، الأصفار البادئة، 0.0.0.0، عناوين البث والـ multicast.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{label}: هذا الحقل مطلوب")
    text = value.strip()
    if not _IPV4_PATTERN.fullmatch(text):
        raise ValidationError(f"{label}: «{text[:40]}» ليس عنوان IPv4 صحيحاً (مثال: 192.168.1.1)")
    try:
        address = ipaddress.IPv4Address(text)
    except ValueError:
        raise ValidationError(f"{label}: «{text}» ليس عنوان IPv4 صحيحاً (مثال: 192.168.1.1)")
    if address.is_unspecified or address.is_multicast or address.is_reserved:
        raise ValidationError(f"{label}: العنوان {text} غير صالح للفحص")
    return str(address)


def _to_int(value, label: str, minimum: int, maximum: int) -> int:
    """يحوّل القيمة إلى رقم صحيح ضمن حدود، أو يرفع ValidationError."""
    if isinstance(value, bool):
        raise ValidationError(f"{label}: قيمة غير صالحة")
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValidationError(f"{label}: يجب إدخال رقم صحيح")
    if not minimum <= number <= maximum:
        raise ValidationError(f"{label}: يجب أن تكون القيمة بين {minimum} و {maximum}")
    return number


def validate_settings(data: dict, current: dict) -> dict:
    """يدمج الحقول المرسلة مع الإعدادات الحالية ويتحقق من الجميع."""
    merged = dict(current)
    for key in config.DEFAULT_SETTINGS:
        if key in data:
            merged[key] = data[key]

    clean = {
        "router_ip": validate_ipv4(merged["router_ip"], "عنوان الراوتر"),
        "internet_test_ip": validate_ipv4(merged["internet_test_ip"], "عنوان اختبار الإنترنت"),
        "interval_seconds": _to_int(
            merged["interval_seconds"], "فترة الفحص (ثوانٍ)",
            config.INTERVAL_MIN, config.INTERVAL_MAX),
        "latency_threshold_ms": _to_int(
            merged["latency_threshold_ms"], "حد تحذير زمن الاستجابة (ms)",
            config.THRESHOLD_MIN, config.THRESHOLD_MAX),
    }
    if clean["router_ip"] == clean["internet_test_ip"]:
        raise ValidationError(
            "عنوان اختبار الإنترنت يجب أن يختلف عن عنوان الراوتر "
            "حتى يمكن التمييز بين المشكلتين")
    return clean


def validate_device(data: dict) -> dict:
    """يتحقق من بيانات جهاز (الاسم، العنوان، النوع) ويعيدها منظّفة."""
    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("اسم الجهاز مطلوب")
    name = " ".join(name.split())  # توحيد المسافات وإزالة الأسطر الجديدة
    if len(name) > config.DEVICE_NAME_MAX_LEN:
        raise ValidationError(f"اسم الجهاز طويل جداً (الحد الأقصى {config.DEVICE_NAME_MAX_LEN} حرفاً)")

    ip = validate_ipv4(data.get("ip"), "عنوان الجهاز")

    device_type = data.get("device_type") or "other"
    if device_type not in config.DEVICE_TYPES:
        raise ValidationError("نوع الجهاز غير صالح")
    return {"name": name, "ip": ip, "device_type": device_type}


# ====================================================================== الإعدادات
def _parse_settings(raw: dict) -> dict:
    """يحوّل القيم النصية المخزنة إلى أنواعها الصحيحة، ويستخدم الافتراضي عند أي مشكلة."""
    result = dict(config.DEFAULT_SETTINGS)
    for key, default in config.DEFAULT_SETTINGS.items():
        if key in raw:
            try:
                result[key] = type(default)(raw[key])
            except (TypeError, ValueError):
                pass
    return result


def get_settings() -> dict:
    with db() as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
    return _parse_settings({row["key"]: row["value"] for row in rows})


def save_settings(data: dict) -> dict:
    """
    يتحقق من الإعدادات ويحفظها. إذا تغيّر عنوان الراوتر أو اختبار الإنترنت
    تُصفَّر حالته حتى لا تُسجَّل تغييرات حالة كاذبة من الفحص القديم.
    """
    current = get_settings()
    clean = validate_settings(data, current)
    ts = now_str()
    with db() as conn:
        for key, value in clean.items():
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(value)),
            )
        for target_key, setting_key, label in (
            ("router", "router_ip", "عنوان الراوتر"),
            ("internet", "internet_test_ip", "عنوان اختبار الإنترنت"),
        ):
            if clean[setting_key] != current[setting_key]:
                conn.execute(
                    "UPDATE system_targets SET ip = ?, status = 'unknown', response_ms = NULL, "
                    "last_success = NULL, last_check = NULL WHERE key = ?",
                    (clean[setting_key], target_key),
                )
                conn.execute(
                    "INSERT INTO events (ts, level, message, target_name, ip) VALUES (?,?,?,?,?)",
                    (ts, "info", f"تم تغيير {label} إلى {clean[setting_key]}", "", clean[setting_key]),
                )
    return clean


# ====================================================================== الراوتر واختبار الإنترنت
def get_system_targets() -> dict:
    """يعيد {'router': {...}, 'internet': {...}}."""
    with db() as conn:
        rows = conn.execute("SELECT * FROM system_targets").fetchall()
    targets = {row["key"]: dict(row) for row in rows}
    if "router" not in targets or "internet" not in targets:
        # حالة نادرة: تم حذف الصفوف يدوياً. نعيد إنشاءها.
        init_db()
        return get_system_targets()
    return targets


# ====================================================================== الأجهزة
def _device_dict(row) -> dict:
    device = dict(row)
    device["type_label"] = config.DEVICE_TYPES.get(device["device_type"], "أخرى")
    return device


def list_devices() -> list:
    with db() as conn:
        rows = conn.execute("SELECT * FROM devices ORDER BY id").fetchall()
    return [_device_dict(row) for row in rows]


def get_device(device_id: int) -> dict:
    with db() as conn:
        row = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
    if row is None:
        raise NotFoundError("الجهاز غير موجود")
    return _device_dict(row)


def add_device(data: dict) -> dict:
    clean = validate_device(data)
    ts = now_str()
    try:
        with db() as conn:
            count = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            if count >= config.MAX_DEVICES:
                raise ValidationError(f"تم الوصول إلى الحد الأقصى للأجهزة ({config.MAX_DEVICES})")
            cursor = conn.execute(
                "INSERT INTO devices (name, ip, device_type, created_at) VALUES (?,?,?,?)",
                (clean["name"], clean["ip"], clean["device_type"], ts),
            )
            device_id = cursor.lastrowid
            conn.execute(
                "INSERT INTO events (ts, level, message, target_name, ip) VALUES (?,?,?,?,?)",
                (ts, "info", f"تمت إضافة الجهاز «{clean['name']}» ({clean['ip']}) للمراقبة",
                 clean["name"], clean["ip"]),
            )
    except sqlite3.IntegrityError:
        raise ValidationError(f"العنوان {clean['ip']} مضاف مسبقاً لجهاز آخر")
    return get_device(device_id)


def update_device(device_id: int, data: dict) -> dict:
    existing = get_device(device_id)
    clean = validate_device(data)
    ts = now_str()
    try:
        with db() as conn:
            if clean["ip"] != existing["ip"]:
                # عنوان جديد = جهاز جديد من ناحية الحالة، فتُصفَّر النتائج القديمة
                conn.execute(
                    "UPDATE devices SET name=?, ip=?, device_type=?, status='unknown', "
                    "response_ms=NULL, last_success=NULL, last_check=NULL WHERE id=?",
                    (clean["name"], clean["ip"], clean["device_type"], device_id),
                )
            else:
                conn.execute(
                    "UPDATE devices SET name=?, device_type=? WHERE id=?",
                    (clean["name"], clean["device_type"], device_id),
                )
            conn.execute(
                "INSERT INTO events (ts, level, message, target_name, ip) VALUES (?,?,?,?,?)",
                (ts, "info", f"تم تعديل بيانات الجهاز «{clean['name']}» ({clean['ip']})",
                 clean["name"], clean["ip"]),
            )
    except sqlite3.IntegrityError:
        raise ValidationError(f"العنوان {clean['ip']} مضاف مسبقاً لجهاز آخر")
    return get_device(device_id)


def delete_device(device_id: int) -> None:
    device = get_device(device_id)
    with db() as conn:
        conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
        conn.execute(
            "INSERT INTO events (ts, level, message, target_name, ip) VALUES (?,?,?,?,?)",
            (now_str(), "info", f"تم حذف الجهاز «{device['name']}» ({device['ip']}) من المراقبة",
             device["name"], device["ip"]),
        )


# ====================================================================== نتائج الفحص والأحداث
def save_cycle(results: list, events: list, ts: str) -> None:
    """
    يحفظ نتائج دورة فحص كاملة وأحداثها في عملية واحدة (كلها أو لا شيء).

    كل عنصر في results: dict فيه
        kind ('router' | 'internet' | 'device'), id (للأجهزة)، name، ip،
        online (bool)، response_ms (float أو None)، status
    كل عنصر في events: (level, message, target_name, ip)

    شرط ip في تحديث الحالة يمنع كتابة نتيجة قديمة إذا عُدّل عنوان الهدف أثناء الفحص.
    """
    with db() as conn:
        for item in results:
            if item["kind"] == "device":
                target_key = f"device:{item['id']}"
            else:
                target_key = item["kind"]
            response_ms = item["response_ms"] if item["online"] else None
            conn.execute(
                "INSERT INTO checks (ts, target_key, target_name, ip, online, response_ms) "
                "VALUES (?,?,?,?,?,?)",
                (ts, target_key, item["name"], item["ip"], 1 if item["online"] else 0, response_ms),
            )
            table = "devices" if item["kind"] == "device" else "system_targets"
            where = "id = ?" if item["kind"] == "device" else "key = ?"
            where_value = item["id"] if item["kind"] == "device" else item["kind"]
            conn.execute(
                f"UPDATE {table} SET status = ?, response_ms = ?, last_check = ?, "
                f"last_success = CASE WHEN ? THEN ? ELSE last_success END "
                f"WHERE {where} AND ip = ?",
                (item["status"], response_ms, ts,
                 1 if item["online"] else 0, ts, where_value, item["ip"]),
            )
        for level, message, target_name, ip in events:
            conn.execute(
                "INSERT INTO events (ts, level, message, target_name, ip) VALUES (?,?,?,?,?)",
                (ts, level, message, target_name, ip),
            )


def add_event(level: str, message: str, target_name: str = "", ip: str = "") -> None:
    with db() as conn:
        conn.execute(
            "INSERT INTO events (ts, level, message, target_name, ip) VALUES (?,?,?,?,?)",
            (now_str(), level, message, target_name, ip),
        )


def get_recent_events(limit: int = 15) -> list:
    with db() as conn:
        rows = conn.execute(
            "SELECT ts, level, message, target_name, ip FROM events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_history(target_key: str, limit: int = 60) -> list:
    """آخر نتائج فحص هدف معيّن، مرتبة من الأقدم إلى الأحدث."""
    with db() as conn:
        rows = conn.execute(
            "SELECT ts, online, response_ms FROM checks WHERE target_key = ? "
            "ORDER BY id DESC LIMIT ?",
            (target_key, limit),
        ).fetchall()
    points = [
        {"ts": row["ts"], "online": bool(row["online"]), "response_ms": row["response_ms"]}
        for row in rows
    ]
    points.reverse()
    return points


def prune_old(days: int = None) -> None:
    """يحذف سجلات الفحص والأحداث الأقدم من مدة الاحتفاظ."""
    days = days or config.HISTORY_RETENTION_DAYS
    cutoff = (datetime.now() - timedelta(days=days)).isoformat(timespec="seconds")
    with db() as conn:
        conn.execute("DELETE FROM checks WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
