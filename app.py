"""
app.py - واجهة الويب (Flask) لتطبيق مِرْصاد

يقدّم لوحة التحكم وواجهة JSON بسيطة (API) ويشغّل خدمة المراقبة في الخلفية.
منطق الفحص كله موجود في monitor.py وقاعدة البيانات في database.py.

التشغيل:
    python app.py              تشغيل التطبيق
    python app.py --init-db    تجهيز قاعدة البيانات فقط ثم الخروج

الخادم يعمل على 127.0.0.1 فقط (من هذا الكمبيوتر وحده).
"""

import argparse
import logging
import sqlite3
import sys

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

import config
import database as db
import monitor

app = Flask(__name__)
app.json.ensure_ascii = False      # عرض العربية كما هي في ردود JSON
app.json.sort_keys = False

log = logging.getLogger("mersad.app")

# العناوين المسموح بها في ترويسة Host. هذا يمنع مواقع الإنترنت الأخرى
# (CSRF / DNS rebinding) من التحكم بالتطبيق عبر متصفح المستخدم.
_ALLOWED_HOSTS = {
    "127.0.0.1", "localhost",
    f"127.0.0.1:{config.PORT}", f"localhost:{config.PORT}",
}
_ALLOWED_ORIGINS = {f"http://{host}" for host in _ALLOWED_HOSTS}

_HTTP_MESSAGES = {
    403: "الطلب مرفوض",
    404: "الصفحة أو العنصر المطلوب غير موجود",
    405: "طريقة الطلب غير مسموحة",
    415: "يجب إرسال البيانات بصيغة JSON",
}


# ====================================================================== الحماية
@app.before_request
def guard_requests():
    """يسمح فقط بالطلبات القادمة من لوحة التحكم المحلية."""
    if request.host not in _ALLOWED_HOSTS:
        return jsonify({"error": _HTTP_MESSAGES[403]}), 403
    origin = request.headers.get("Origin")
    if origin and origin not in _ALLOWED_ORIGINS:
        return jsonify({"error": _HTTP_MESSAGES[403]}), 403
    if request.method in ("POST", "PUT", "PATCH") and not request.is_json:
        return jsonify({"error": _HTTP_MESSAGES[415]}), 415
    return None


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


# ====================================================================== معالجة الأخطاء
@app.errorhandler(db.ValidationError)
def handle_validation(error):
    return jsonify({"error": str(error)}), 400


@app.errorhandler(db.NotFoundError)
def handle_not_found(error):
    return jsonify({"error": str(error)}), 404


@app.errorhandler(sqlite3.Error)
def handle_database(error):
    log.exception("database error")
    return jsonify({"error": "تعذّر الوصول إلى قاعدة البيانات. أعد تشغيل التطبيق وحاول مجدداً."}), 500


@app.errorhandler(HTTPException)
def handle_http(error):
    message = _HTTP_MESSAGES.get(error.code, "تعذّر تنفيذ الطلب")
    return jsonify({"error": message}), error.code


@app.errorhandler(Exception)
def handle_unexpected(error):
    log.exception("unexpected error")
    return jsonify({"error": "حدث خطأ غير متوقع في التطبيق. راجع نافذة الأوامر لمعرفة التفاصيل."}), 500


def _json_body() -> dict:
    """يقرأ جسم الطلب كـ JSON ويتأكد أنه كائن (dict)."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise db.ValidationError("البيانات المرسلة غير صالحة")
    return data


# ====================================================================== الصفحات
@app.get("/")
def index():
    return render_template("index.html")


# ====================================================================== API
@app.get("/api/status")
def api_status():
    """كل بيانات لوحة التحكم في استجابة واحدة."""
    return jsonify(monitor.get_dashboard_data())


@app.get("/api/devices")
def api_devices_list():
    return jsonify(db.list_devices())


@app.post("/api/devices")
def api_devices_add():
    device = db.add_device(_json_body())
    monitor.service.trigger_now()   # فحص الجهاز الجديد فوراً
    return jsonify(device), 201


@app.put("/api/devices/<int:device_id>")
def api_devices_update(device_id):
    device = db.update_device(device_id, _json_body())
    monitor.service.trigger_now()
    return jsonify(device)


@app.delete("/api/devices/<int:device_id>")
def api_devices_delete(device_id):
    db.delete_device(device_id)
    return jsonify({"ok": True})


@app.get("/api/settings")
def api_settings_get():
    return jsonify(db.get_settings())


@app.put("/api/settings")
def api_settings_update():
    settings = db.save_settings(_json_body())
    monitor.service.trigger_now()
    return jsonify(settings)


@app.get("/api/history")
def api_history():
    """
    سجل زمن الاستجابة لهدف واحد.
    المعامل target: router أو internet أو device:<id>   والمعامل limit: 10 إلى 300
    """
    target = request.args.get("target", "router")
    try:
        limit = max(10, min(300, int(request.args.get("limit", 60))))
    except ValueError:
        raise db.ValidationError("قيمة limit غير صالحة")

    if target in ("router", "internet"):
        info = db.get_system_targets()[target]
        name, ip = info["name"], info["ip"]
    elif target.startswith("device:") and target[7:].isdigit():
        device = db.get_device(int(target[7:]))
        name, ip = device["name"], device["ip"]
    else:
        raise db.ValidationError("الهدف المطلوب غير صالح")

    return jsonify({
        "target": target, "name": name, "ip": ip,
        "threshold": db.get_settings()["latency_threshold_ms"],
        "points": db.get_history(target, limit),
    })


@app.post("/api/check-now")
def api_check_now():
    monitor.service.trigger_now()
    return jsonify({"ok": True}), 202


# ====================================================================== التشغيل
def main() -> int:
    parser = argparse.ArgumentParser(description="MERSAD Network Monitor v" + config.VERSION)
    parser.add_argument("--init-db", action="store_true",
                        help="initialize the database and exit")
    args = parser.parse_args()

    # نافذة الأوامر في ويندوز قد لا تدعم كل الحروف؛ نمنع توقف البرنامج بسبب الطباعة
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s: %(message)s")

    try:
        corrupt_backup = db.init_db()
    except (sqlite3.Error, OSError) as exc:
        print(f"ERROR: cannot prepare the database at {config.DB_PATH}: {exc}")
        return 1
    if corrupt_backup:
        print(f"WARNING: the old database was damaged and was moved to: {corrupt_backup}")
        print("A new empty database was created.")

    if args.init_db:
        print(f"Database ready: {config.DB_PATH}")
        return 0

    monitor.service.start()
    print(f"MERSAD {config.VERSION} is running.")
    print(f"Open in your browser: http://{config.HOST}:{config.PORT}")
    print("Press Ctrl+C to stop.")
    try:
        app.run(host=config.HOST, port=config.PORT, debug=False,
                use_reloader=False, threaded=True)
    except OSError as exc:
        print(f"ERROR: cannot start the server on port {config.PORT}: {exc}")
        print("Another program may be using this port. "
              "Set a different one, e.g.:  set MERSAD_PORT=5050  then run again.")
        return 1
    finally:
        monitor.service.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
