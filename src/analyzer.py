import re
from collections import defaultdict
from datetime import datetime

LOG_FILE = "logs/sample_auth.log"
REPORT_FILE = "reports/security_report.txt"

FAILED_LOGIN_THRESHOLD = 3
SUSPICIOUS_IPS = ["203.0.113.55"]
KNOWN_MALICIOUS_IPS = {
    "203.0.113.55": {
        "country": "Russia",
        "reputation": "High Risk"
    }
}

failed_attempts = defaultdict(int)
alerts = []

with open(LOG_FILE, "r") as file:
    for line in file:
        match = re.search(r"Failed password for (\w+) from ([\d.]+)", line)

        if match:
            username = match.group(1)
            ip_address = match.group(2)
            failed_attempts[(username, ip_address)] += 1

for (username, ip_address), attempts in failed_attempts.items():
    if attempts >= FAILED_LOGIN_THRESHOLD:
        threat_score = attempts * 10

        if ip_address in SUSPICIOUS_IPS:
            threat_score += 25

        if threat_score >= 50:
            severity = "HIGH"
        elif threat_score >= 30:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        ip_info = KNOWN_MALICIOUS_IPS.get(
        ip_address,
        {
            "country": "Unknown",
            "reputation": "Unknown"
        }
    )   

    alerts.append({
        "username": username,
        "ip_address": ip_address,
        "attempts": attempts,
        "threat_score": threat_score,
        "severity": severity,
        "country": ip_info["country"],
        "reputation": ip_info["reputation"]
    })

alerts.sort(key=lambda alert: alert["threat_score"], reverse=True)
with open(REPORT_FILE, "w") as report:
    report.write("Security Incident Report\n")
    report.write("========================\n")
    report.write(f"Generated At: {datetime.now()}\n\n")

    if not alerts:
        report.write("No suspicious activity detected.\n")
    else:
        for alert in alerts:
            report.write("Possible brute-force attack detected\n")
            report.write(f"Severity: {alert['severity']}\n")
            report.write(f"Username: {alert['username']}\n")
            report.write(f"IP Address: {alert['ip_address']}\n")
            report.write(f"Failed Attempts: {alert['attempts']}\n")
            report.write(f"Threat Score: {alert['threat_score']}\n")
            report.write(f"Country: {alert['country']}\n")
            report.write(f"Reputation: {alert['reputation']}\n")
            report.write("\n")

print(f"Report generated: {REPORT_FILE}")