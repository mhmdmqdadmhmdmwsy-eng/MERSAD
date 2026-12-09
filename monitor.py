"""
monitor.py - محرك المراقبة (منفصل تماماً عن واجهة الويب)

المسؤوليات:
  * تنفيذ فحص ICMP ping عبر أمر ping الخاص بنظام ويندوز (subprocess).
  * فحص الراوتر وعنوان اختبار الإنترنت والأجهزة التي أضافها المستخدم فقط.
  * تسجيل النتائج والأحداث في قاعدة البيانات.
  * تشخيص الحالة العامة (راوتر / إنترنت / جهاز / يعمل طبيعياً).
  * تشغيل الفحص الدوري في خيط خلفي (MonitorService).

قيد أمان: هذا الملف لا يفعل شيئاً سوى إرسال ping لعناوين صالحة. لا يوجد
فحص منافذ ولا مسح شبكة ولا دخول إلى الراوتر ولا التقاط حزم.
لا يستورد هذا الملف Flask.
"""

import logging
import platform
import re
import statistics
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Optional

import config
import database as db

log = logging.getLogger("mersad.monitor")

IS_WINDOWS = platform.system() == "Windows"

# على ويندوز يُعاد رمز 0 أحياناً مع رسالة "Destination host unreachable"،
# لذلك نعتمد أيضاً على وجود TTL=<رقم> في ناتج ping كدليل على رد حقيقي.
_TTL_RE = re.compile(r"TTL\s*=\s*\d+", re.IGNORECASE)
# يلتقط time=12ms أو time<1ms أو time=0.5 ms
_TIME_RE = re.compile(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*ms", re.IGNORECASE)

# حالات الأهداف: online / warning / offline / unknown
RESPONDING = ("online", "warning")


# ====================================================================== ping
@dataclass
class PingResult:
    online: bool
    response_ms: Optional[float]
    error: Optional[str] = None   # يُملأ فقط إذا تعذّر تشغيل أمر ping نفسه


def _ping_once(ip: str, timeout_ms: int) -> PingResult:
    """ينفّذ محاولة ping واحدة. المعامل ip يجب أن يكون تم التحقق منه مسبقاً."""
    if IS_WINDOWS:
        command = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        seconds = max(1, -(-timeout_ms // 1000))  # تقريب لأعلى
        command = ["ping", "-c", "1", "-W", str(seconds), ip]

    kwargs = {}
    if IS_WINDOWS:
        # منع ظهور نافذة سوداء مع كل فحص
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    started = time.perf_counter()
    try:
        # قائمة وسائط بدون shell: لا مجال لحقن أوامر
        completed = subprocess.run(
            command, capture_output=True, timeout=timeout_ms / 1000 + 3, **kwargs
        )
    except FileNotFoundError:
        return PingResult(False, None, "أمر ping غير موجود على هذا الجهاز")
    except subprocess.TimeoutExpired:
        return PingResult(False, None)
    except OSError as exc:
        return PingResult(False, None, f"تعذّر تشغيل أمر ping: {exc}")
    elapsed_ms = (time.perf_counter() - started) * 1000

    output = completed.stdout.decode("utf-8", errors="replace")
    if IS_WINDOWS:
        replied = completed.returncode == 0 and _TTL_RE.search(output) is not None
    else:
        replied = completed.returncode == 0
    if not replied:
        return PingResult(False, None)

    match = _TIME_RE.search(output)
    if match:
        response_ms = float(match.group(1).replace(",", "."))
    else:
        # بعض لغات ويندوز تكتب الوحدة بشكل مختلف: نستخدم الزمن المقاس بدلاً منه
        response_ms = elapsed_ms
    return PingResult(True, round(response_ms, 1))


def ping_host(ip: str, timeout_ms: int = None, attempts: int = None) -> PingResult:
    """
    يفحص عنواناً بـ ICMP ping. يُجرّب عدة محاولات قبل اعتباره غير مستجيب،
    حتى لا يُحتسب فقدان حزمة واحدة كانقطاع.
    """
    timeout_ms = timeout_ms or config.PING_TIMEOUT_MS
    attempts = attempts or config.PING_ATTEMPTS
    try:
        ip = db.validate_ipv4(ip)
    except db.ValidationError as exc:
        return PingResult(False, None, str(exc))

    result = PingResult(False, None)
    for _ in range(attempts):
        result = _ping_once(ip, timeout_ms)
        if result.online or result.error:
            break
    return result


# ====================================================================== تصنيف الحالة
def classify(online: bool, response_ms: Optional[float], threshold_ms: float) -> str:
    """offline إذا لم يرد، warning إذا تجاوز زمن الاستجابة الحد، وإلا online."""
    if not online:
        return "offline"
    if response_ms is not None and response_ms > threshold_ms:
        return "warning"
    return "online"


def _label(kind: str, name: str, ip: str) -> str:
    if kind == "router":
        return f"الراوتر ({ip})"
    if kind == "internet":
        return f"عنوان اختبار الإنترنت ({ip})"
    return f"الجهاز «{name}» ({ip})"


def build_event(kind, name, ip, previous, current, response_ms):
    """
    يعيد (level, message) إذا تغيّرت الحالة بشكل يستحق التسجيل، وإلا None.
    الانتقال من unknown (أول فحص) إلى online لا يُسجَّل حتى لا يمتلئ السجل.
    """
    if previous == current:
        return None
    label = _label(kind, name, ip)
    ms = "" if response_ms is None else f" ({response_ms:g} ms)"

    if current == "offline":
        return ("error", f"{label} لم يردّ على فحص ping")
    if current == "warning":
        if previous == "offline":
            return ("warning", f"{label}: عاد الرد لكن زمن الاستجابة مرتفع{ms}")
        return ("warning", f"{label}: زمن الاستجابة مرتفع{ms}")
    if current == "online":
        if previous == "offline":
            return ("success", f"{label}: عاد الاتصال{ms}")
        if previous == "warning":
            return ("info", f"{label}: عاد زمن الاستجابة إلى المعدل الطبيعي{ms}")
    return None


# ====================================================================== التشخيص
def diagnose(router: dict, internet: dict, devices: list) -> dict:
    """
    يلخّص المشكلة الحالية اعتماداً على نتائج آخر فحص فقط.

    يعيد dict: code, status (online|warning|offline|unknown), title, detail
    ملاحظة: النتائج تصف فحص ping الأخير، ولا تدّعي أن الإنترنت كله مقطوع.
    """
    router_status = router["status"]
    internet_status = internet["status"]

    if router_status == "unknown" or internet_status == "unknown":
        return {
            "code": "pending", "status": "unknown",
            "title": "جارٍ إجراء الفحص الأول…",
            "detail": "ستظهر الحالة بعد اكتمال أول دورة فحص.",
        }

    offline_devices = [d for d in devices if d["status"] == "offline"]
    slow = [d for d in devices if d["status"] == "warning"]
    internet_text = (
        f"فحص عنوان الإنترنت ({internet['ip']}) "
        + ("نجح." if internet_status in RESPONDING else "فشل.")
    )

    if router_status == "offline":
        detail = (
            f"لم يردّ الراوتر ({router['ip']}) على فحص ping. قد يكون متوقفاً أو أن "
            "اتصال هذا الكمبيوتر بالشبكة المحلية مقطوع. "
        )
        status = "offline"
        if internet_status in RESPONDING:
            # الإنترنت يعمل رغم عدم رد الراوتر: غالباً الراوتر يمنع ICMP أو العنوان غير صحيح
            detail += (
                "لكن فحص الإنترنت نجح، فمن المحتمل أن الراوتر يمنع ping أو أن عنوانه "
                "في الإعدادات غير صحيح."
            )
            status = "warning"
        else:
            detail += internet_text
        return {"code": "router_unreachable", "status": status,
                "title": "الراوتر لا يستجيب", "detail": detail}

    if internet_status == "offline":
        return {
            "code": "internet_unreachable", "status": "offline",
            "title": "تعذّر الوصول إلى عنوان اختبار الإنترنت",
            "detail": (
                f"الراوتر يستجيب، لكن العنوان الخارجي ({internet['ip']}) لم يردّ على فحص "
                "ping. هذا لا يعني بالضرورة أن الإنترنت كله مقطوع؛ قد يمنع ذلك العنوان "
                "ping أو تكون المشكلة لدى مزوّد الخدمة. جرّب عنواناً آخر في الإعدادات للتأكد."
            ),
        }

    if offline_devices:
        names = "، ".join(d["name"] for d in offline_devices[:5])
        more = "" if len(offline_devices) <= 5 else f" و{len(offline_devices) - 5} آخرين"
        return {
            "code": "device_unreachable", "status": "warning",
            "title": f"{len(offline_devices)} جهاز لا يستجيب",
            "detail": f"الراوتر والإنترنت يعملان. الأجهزة التي لم تردّ: {names}{more}.",
        }

    slow_names = []
    if router_status == "warning":
        slow_names.append("الراوتر")
    if internet_status == "warning":
        slow_names.append("الإنترنت")
    slow_names += [d["name"] for d in slow]
    if slow_names:
        return {
            "code": "high_latency", "status": "warning",
            "title": "زمن الاستجابة مرتفع",
            "detail": "الاتصال يعمل لكن زمن الاستجابة أعلى من الحد في: "
                      + "، ".join(slow_names[:5]) + ".",
        }

    return {
        "code": "ok", "status": "online",
        "title": "الاتصال يعمل بشكل طبيعي",
        "detail": "الراوتر والإنترنت وجميع الأجهزة المضافة تستجيب.",
    }


# ====================================================================== دورة الفحص
def run_cycle() -> Optional[str]:
    """
    ينفّذ دورة فحص واحدة: الراوتر + اختبار الإنترنت + كل الأجهزة المضافة.
    تُنفَّذ الفحوص بالتوازي ثم تُحفظ النتائج في عملية واحدة.
    يعيد رسالة خطأ إذا تعذّر تشغيل ping نفسه، وإلا None.
    """
    settings = db.get_settings()
    threshold = settings["latency_threshold_ms"]
    targets = db.get_system_targets()
    devices = db.list_devices()

    jobs = [
        {"kind": "router", "id": None, "name": targets["router"]["name"],
         "ip": targets["router"]["ip"], "previous": targets["router"]["status"]},
        {"kind": "internet", "id": None, "name": targets["internet"]["name"],
         "ip": targets["internet"]["ip"], "previous": targets["internet"]["status"]},
    ]
    for device in devices:
        jobs.append({"kind": "device", "id": device["id"], "name": device["name"],
                     "ip": device["ip"], "previous": device["status"]})

    with ThreadPoolExecutor(max_workers=min(16, len(jobs))) as pool:
        pings = list(pool.map(lambda job: ping_host(job["ip"]), jobs))

    ts = db.now_str()
    results, events, error = [], [], None
    for job, ping in zip(jobs, pings):
        if ping.error and error is None:
            error = ping.error
        status = classify(ping.online, ping.response_ms, threshold)
        results.append({
            "kind": job["kind"], "id": job["id"], "name": job["name"], "ip": job["ip"],
            "online": ping.online, "response_ms": ping.response_ms, "status": status,
        })
        if ping.error:
            continue  # لا نسجّل تغيير حالة بسبب عطل في أمر ping نفسه
        event = build_event(job["kind"], job["name"], job["ip"],
                            job["previous"], status, ping.response_ms)
        if event:
            events.append((event[0], event[1], job["name"], job["ip"]))

    if error:
        # لا نحفظ نتائج "غير متصل" كاذبة إذا كان ping نفسه لا يعمل
        return error
    db.save_cycle(results, events, ts)
    return None


# ====================================================================== الخدمة الخلفية
class MonitorService:
    """خيط خلفي يشغّل run_cycle كل فترة (interval_seconds) حتى يُطلب إيقافه."""

    def __init__(self):
        self._thread = None
        self._stop = threading.Event()
        self._wake = threading.Event()   # لتنفيذ فحص فوري عند الطلب
        self._lock = threading.Lock()
        self.last_cycle = None
        self.last_error = None

    def start(self) -> None:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop.clear()
            self._wake.clear()
            self._thread = threading.Thread(target=self._run, name="mersad-monitor", daemon=True)
            self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        self._wake.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout)

    def trigger_now(self) -> None:
        """يطلب دورة فحص فورية دون انتظار الفترة."""
        self._wake.set()

    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def info(self) -> dict:
        return {
            "running": self.is_running(),
            "last_cycle": self.last_cycle,
            "last_error": self.last_error,
            "server_time": db.now_str(),
        }

    def _run(self) -> None:
        try:
            db.add_event("info", "بدأت المراقبة")
        except Exception:
            log.exception("failed to write start event")

        last_prune = 0.0
        while not self._stop.is_set():
            started = time.monotonic()
            try:
                self.last_error = run_cycle()
                self.last_cycle = db.now_str()
            except Exception as exc:  # لا نسمح لخطأ واحد بإيقاف المراقبة
                log.exception("monitoring cycle failed")
                self.last_error = f"حدث خطأ أثناء الفحص: {exc}"

            if time.monotonic() - last_prune > 3600:
                try:
                    db.prune_old()
                    last_prune = time.monotonic()
                except Exception:
                    log.exception("prune failed")

            try:
                interval = db.get_settings()["interval_seconds"]
            except Exception:
                interval = config.DEFAULT_SETTINGS["interval_seconds"]
            remaining = max(1.0, interval - (time.monotonic() - started))
            self._wake.wait(timeout=remaining)
            self._wake.clear()


service = MonitorService()


# ====================================================================== بيانات لوحة التحكم
def get_dashboard_data() -> dict:
    """يجمع كل ما تحتاجه الواجهة في استجابة واحدة (قراءة فقط من قاعدة البيانات)."""
    settings = db.get_settings()
    targets = db.get_system_targets()
    devices = db.list_devices()

    router, internet = targets["router"], targets["internet"]
    counts = {
        "online": sum(1 for d in devices if d["status"] in RESPONDING),
        "offline": sum(1 for d in devices if d["status"] == "offline"),
        "unknown": sum(1 for d in devices if d["status"] == "unknown"),
        "total": len(devices),
    }

    # متوسط زمن الاستجابة للأهداف التي ردّت في آخر فحص (الراوتر + الإنترنت + الأجهزة)
    samples = [
        t["response_ms"] for t in [router, internet, *devices]
        if t["status"] in RESPONDING and t["response_ms"] is not None
    ]
    if samples:
        average = round(statistics.mean(samples), 1)
        average_status = "warning" if average > settings["latency_threshold_ms"] else "online"
    else:
        average, average_status = None, "unknown"

    return {
        "app": {"name": config.APP_NAME_AR, "subtitle": config.APP_NAME_EN,
                "version": config.VERSION},
        "overall": diagnose(router, internet, devices),
        "router": router,
        "internet": internet,
        "counts": counts,
        "avg_latency": {"value": average, "status": average_status},
        "devices": devices,
        "events": db.get_recent_events(15),
        "settings": settings,
        "device_types": config.DEVICE_TYPES,
        "monitor": service.info(),
    }
