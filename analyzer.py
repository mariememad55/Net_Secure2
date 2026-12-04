
import json
import argparse
from datetime import datetime

from scanner_module import scan_target

# ==========================================
# 1. SECURITY RULES
# ==========================================

SECURITY_RULES = {
    21: {
        "risk": "High",
        "problem": "Traditional FTP may transmit data without encryption.",
        "recommendation": "Use SFTP or properly configured FTPS."
    },
    23: {
        "risk": "High",
        "problem": "Telnet does not encrypt communication.",
        "recommendation": "Disable Telnet and use SSH."
    },
    445: {
        "risk": "High",
        "problem": "SMB exposure may allow unauthorized network access.",
        "recommendation": "Restrict SMB access and disable SMBv1."
    },
    3389: {
        "risk": "Medium",
        "problem": "Exposed Remote Desktop may be targeted by attackers.",
        "recommendation": "Restrict RDP access and enable MFA."
    },
    3306: {
        "risk": "Medium",
        "problem": "MySQL may be exposed to unauthorized connections.",
        "recommendation": "Allow database access only from trusted hosts."
    },
    5432: {
        "risk": "Medium",
        "problem": "PostgreSQL may be exposed to unauthorized connections.",
        "recommendation": "Restrict database access using firewall rules."
    },
    5900: {
        "risk": "High",
        "problem": "VNC remote access may expose desktop sessions.",
        "recommendation": "Restrict VNC access and use secure tunneling."
    },
    80: {
        "risk": "Low",
        "problem": "HTTP does not encrypt web traffic.",
        "recommendation": "Use HTTPS and configure HTTP redirection."
    }
}

# ==========================================
# 2. ANALYZE ONE OPEN PORT
# ==========================================

def analyze_port(port_info):

    port_number = port_info["port"]
    service_name = port_info.get("service", "Unknown")
    version = port_info.get("version", "Unknown")

    # Check whether the port has a predefined security rule
    rule = SECURITY_RULES.get(port_number)

    # Additional check for FTP and Telnet services
    if service_name.lower() == "telnet":
        rule = SECURITY_RULES[23]

    elif service_name.lower() == "ftp":
        rule = SECURITY_RULES[21]

    if rule:

        result = {
            "port": port_number,
            "service": service_name,
            "version": version,
            "risk": rule["risk"],
            "problem": rule["problem"],
            "recommendation": rule["recommendation"]
        }

    else:

        result = {
            "port": port_number,
            "service": service_name,
            "version": version,
            "risk": "Unknown",
            "problem": "No specific security rule is configured for this port.",
            "recommendation": "Review the service, version, configuration and access restrictions."
        }

    return result

# ==========================================
# 3. ANALYZE ALL SCAN RESULTS
# ==========================================

def analyze_scan(scan_data):

    report = []

    for host, host_data in scan_data.items():

        for port_info in host_data:

            if port_info.get("state") == "open":

                result = analyze_port(port_info)

                result["ip_address"] = host

                report.append(result)

    return report

# ==========================================
# 4. RUN NMAP SCAN
# ==========================================


def run_nmap_scan(target):

    # Module 1: Scan the target
    scan_result = scan_target(target)

    # Check if scanning returned an error
    if "error" in scan_result:
        print("Scanning Error:", scan_result["error"])
        return {"hosts": []}

    # Convert Module 1 output to Module 2 format
    scan_data = {
        scan_result["ip"]: scan_result["ports"]
}

    return scan_data


# ==========================================
# 5. DISPLAY SECURITY RESULTS
# ==========================================

def display_report(report):

    print("\n========== SECURITY ANALYSIS ==========")

    if not report:
        print("No open ports or findings were returned.")
        return

    for item in report:

        print("\n----------------------------------")
        print("IP Address:", item["ip_address"])
        print("Port:", item["port"])
        print("Service:", item["service"])
        print("Version:", item["version"])
        print("Risk Level:", item["risk"])
        print("Problem:", item["problem"])
        print("Recommendation:", item["recommendation"])

    print("\n=======================================")

# ==========================================
# 6. GENERATE SECURITY STATISTICS
# ==========================================

def generate_statistics(report):

    statistics = {
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Unknown": 0
    }

    for item in report:

        risk = item["risk"]

        statistics[risk] += 1

    return statistics

# ==========================================
# 7. SAVE REPORT AS JSON
# ==========================================

def save_report(report, statistics):

    final_report = {
        "project": "Integrated Network Security System",
        "module": "Security Analysis",
        "scan_date": datetime.now().isoformat(timespec="seconds"),
        "total_findings": len(report),
        "statistics": statistics,
        "findings": report
    }

    with open(
        "security_report.json",
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            final_report,
            file,
            indent=4,
            ensure_ascii=False
        )

    print("\nReport saved as security_report.json")

# ==========================================
# 8. DEMO DATA FOR TESTING
# ==========================================

def get_demo_data():

    return {
        "192.168.1.10": [
            {
                "port": 21,
                "state": "open",
                "service": "ftp",
                "version": "vsftpd 3.0"
            },
            {
                "port": 22,
                "state": "open",
                "service": "ssh",
                "version": "OpenSSH"
            },
            {
                "port": 23,
                "state": "open",
                "service": "telnet",
                "version": "Unknown"
            },
            {
                "port": 443,
                "state": "open",
                "service": "https",
                "version": "Unknown"
            },
            {
                "port": 3306,
                "state": "open",
                "service": "mysql",
                "version": "MySQL"
            }
        ]
    }

# ==========================================
# 9. MAIN PROGRAM
# ==========================================

def main():

    parser = argparse.ArgumentParser(
        description="Network Security Analysis Module"
    )

    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run the analyzer with sample data"
    )

    parser.add_argument(
        "--target",
        default="127.0.0.1",
        help="Authorized IP address or hostname to scan"
    )

    args = parser.parse_args()

    # Select demo data or real Nmap scan
    if args.demo:

        print("Running demonstration mode...")
        scan_data = get_demo_data()

    else:

        scan_data = run_nmap_scan(args.target)

        if scan_data is None:
            return

    # Analyze scan results
    report = analyze_scan(scan_data)

    # Display results
    display_report(report)

    # Generate statistics
    statistics = generate_statistics(report)

    print("\nRisk Statistics:")
    print(statistics)

    # Save final report
    save_report(report, statistics)

if __name__ == "__main__":
    main()