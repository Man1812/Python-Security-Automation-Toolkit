# Python-Security-Automation-Toolkit


A Python security automation project that analyzes SSH authentication logs, identifies suspicious login activity, calculates threat scores, and generates a security incident report.

## Current Features

- Parses SSH authentication logs
- Detects repeated failed login attempts
- Identifies possible brute-force attacks
- Groups failed attempts by username and IP address
- Assigns a threat score to suspicious activity
- Classifies alerts as `LOW`, `MEDIUM`, or `HIGH`
- Flags IP addresses from a simulated malicious-IP dataset
- Adds simulated country and reputation information
- Generates a sorted security incident report

## Project Structure

```text
Python-Security-Automation-Toolkit/
├── logs/
│   └── sample_auth.log
├── reports/
│   └── security_report.txt
├── src/
│   └── analyzer.py
└── README.md
```

## How Threat Scoring Works

The analyzer calculates a threat score using the following rules:

- Each failed login attempt adds 10 points.
- An IP address on the suspicious-IP list adds 25 points.
- An alert is created after at least three failed attempts.

| Threat score | Severity |
|---:|---|
| 50 or higher | HIGH |
| 30–49 | MEDIUM |
| Below 30 | LOW |

## Example Detection

```text
Possible brute-force attack detected
Severity: HIGH
Username: root
IP Address: 203.0.113.55
Failed Attempts: 5
Threat Score: 75
Country: Russia
Reputation: High Risk
```
## Skills Demonstrated

- Python programming
- Security automation
- Log parsing with regular expressions
- SSH authentication-log analysis
- Brute-force attack detection
- Threat scoring and severity classification
- Automated incident-report generation
- Basic threat-intelligence enrichment

## Purpose

This project was created to develop practical cybersecurity automation skills and demonstrate how Python can be used to analyze security logs and identify potentially malicious activity.

## Disclaimer

This project is intended for educational purposes only
