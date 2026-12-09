
import subprocess

# عنوان الراوتر
router_ip = "192.168.1.1"

print("Starting Router Check...")
print("------------------------")

# إرسال 4 طلبات اختبار للراوتر
result = subprocess.run(
    ["ping", "-n", "4", router_ip],
    capture_output=True,
    text=True
)

# عرض نتيجة الفحص
print(result.stdout)

if result.returncode == 0:
    print("Router is reachable!")
else:
    print("Router is not responding!")
