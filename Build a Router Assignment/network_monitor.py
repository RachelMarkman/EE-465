import subprocess
import csv
from datetime import datetime
from collections import defaultdict

GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
PURPLE = "\033[95m"
RESET = "\033[0m"

http_count = 0
mac_counts = defaultdict(int)

command = [
    "tshark", "-i", "eth0", "-l", "-n",
    "-T", "fields",
    "-e", "frame.time_epoch",
    "-e", "eth.src",
    "-e", "ip.src",
    "-e", "http.request",
    "-e", "http.host"
]

process = subprocess.Popen(
    command,
    stdout=subprocess.PIPE,
    text=True,
    bufsize=1
)

print(f"{CYAN}Monitoring eth0... Press Ctrl+C to stop{RESET}")

try:
    with open("network_log.csv", "a", newline="") as logfile:
        writer = csv.writer(logfile)

        if logfile.tell() == 0:
            writer.writerow([
                "Timestamp", "Client IP", "Client MAC",
                "Host", "HTTP Count", "MAC Frame Count"
            ])

        for line in process.stdout:
            fields = line.rstrip("\n").split("\t")

            if len(fields) < 5:
                continue

            timestamp, mac, ip, request, host = fields

            if mac:
                mac_counts[mac] += 1

            domain = host.lower().split(":")[0]

            if request and domain in ("sonoma.edu", "www.sonoma.edu"):
                http_count += 1

                date = datetime.fromtimestamp(
                    float(timestamp)
                ).strftime("%Y-%m-%d %H:%M:%S")

                print(f"\n{GREEN}[HTTP REQUEST DETECTED #{http_count}]{RESET}")
                print(f"Date/Time: {date}")
                print(f"{YELLOW}IP: {ip}{RESET}")
                print(f"{CYAN}MAC: {mac}{RESET}")
                print(f"Host: {host}")
                print(f"{GREEN}HTTP Count: {http_count}{RESET}")
                print(f"{PURPLE}MAC Frame Count: {mac_counts[mac]}{RESET}")
                print("-" * 45, flush=True)

                writer.writerow([
                    date, ip, mac, host,
                    http_count, mac_counts[mac]
                ])
                logfile.flush()

except KeyboardInterrupt:
    print("\nMonitoring stopped.")

finally:
    process.terminate()
    process.wait()
