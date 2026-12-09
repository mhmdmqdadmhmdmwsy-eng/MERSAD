
import socket
import ipaddress
import subprocess
import re
from concurrent.futures import ThreadPoolExecutor

# الحصول على عنوان IP الخاص بالكمبيوتر
def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("1.1.1.1", 80))
        local_ip = s.getsockname()[0]
        s.close()
        return local_ip
    except OSError:
        return None


# فحص جهاز واحد باستخدام Ping
def ping_device(ip):
    subprocess.run(
        ["ping", "-n", "1", "-w", "500", str(ip)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
    )


# قراءة جدول ARP واستخراج الأجهزة
def get_devices(network, local_ip):
    result = subprocess.run(
        ["arp", "-a"],
        capture_output=True,
        text=True,
        errors="replace"
    )

    pattern = re.compile(
        r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+"
        r"((?:[0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2})\s+(\w+)",
        re.MULTILINE
    )

    devices = {}

    for ip, mac, device_type in pattern.findall(result.stdout):
        try:
            address = ipaddress.ip_address(ip)

            if address in network and ip != local_ip:
                devices[ip] = mac.upper()

        except ValueError:
            continue

    return devices


# بداية البرنامج
print("=" * 45)
print("       NETWORK DEVICE SCANNER")
print("=" * 45)

local_ip = get_local_ip()

if local_ip is None:
    print("Could not detect your local IP address.")

else:
    # نفترض أن الشبكة المنزلية /24
    network = ipaddress.ip_network(
        f"{local_ip}/24", strict=False
    )

    print(f"\nYour IP: {local_ip}")
    print(f"Network: {network}")
    print("\nScanning network... Please wait.")

    # فحص عناوين الشبكة
    hosts = [
        ip for ip in network.hosts()
        if str(ip) != local_ip
    ]

    with ThreadPoolExecutor(max_workers=32) as executor:
        list(executor.map(ping_device, hosts))

    # استخراج الأجهزة المكتشفة
    devices = get_devices(network, local_ip)

    print("\n" + "=" * 45)
    print("          DISCOVERED DEVICES")
    print("=" * 45)

    if devices:
        for number, (ip, mac) in enumerate(
            sorted(devices.items()),
            start=1
        ):
            print(f"\nDevice #{number}")
            print(f"IP Address : {ip}")
            print(f"MAC Address: {mac}")

    else:
        print("No devices discovered.")

    print("\n" + "=" * 45)
    print(f"Total discovered devices: {len(devices)}")
    print("Scan completed!")
