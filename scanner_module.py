
import nmap
import ipaddress
import shutil
import os


def get_nmap_scanner():

    # First, check if Nmap path is provided by the user
    nmap_path = os.environ.get("NMAP_PATH")

    # If not provided, search in system PATH
    if not nmap_path:
        nmap_path = shutil.which("nmap")

    if not nmap_path or not os.path.isfile(nmap_path):
        raise FileNotFoundError(
            "Nmap was not found. Install Nmap and add it to PATH "
            "or set the NMAP_PATH environment variable."
        )

    return nmap.PortScanner(nmap_search_path=(nmap_path,))


def scan_target(target_ip):

    scan_results = {
        "ip": target_ip,
        "os": "Unknown",
        "ports": []
    }

    try:
        # Validate IP Address
        ipaddress.ip_address(target_ip)

        # Create Nmap scanner
        scanner = get_nmap_scanner()

        print(f"Scanning {target_ip}... Please wait.")

        try:
            scanner.scan(target_ip, arguments="-sV -O")

        except nmap.PortScannerError:
            print("OS detection failed. Trying normal scan...")
            scanner.scan(target_ip, arguments="-sV")

        hosts = scanner.all_hosts()

        if not hosts:
            return {"error": "Host is down or unreachable."}

        actual_ip = hosts[0]
        scan_results["ip"] = actual_ip

        # Operating System Detection
        if (
            "osmatch" in scanner[actual_ip]
            and len(scanner[actual_ip]["osmatch"]) > 0
        ):
            scan_results["os"] = scanner[actual_ip]["osmatch"][0]["name"]

        # Open Ports Detection
        for protocol in scanner[actual_ip].all_protocols():

            ports = scanner[actual_ip][protocol].keys()

            for port in sorted(ports):

                port_info = scanner[actual_ip][protocol][port]

                if port_info["state"] == "open":

                    product = port_info.get("product", "")
                    version = port_info.get("version", "")

                    full_version = f"{product} {version}".strip() or "Unknown"

                    scan_results["ports"].append({
                        "port": port,
                        "protocol": protocol,
                        "state": port_info["state"],
                        "service": port_info.get("name", "unknown"),
                        "version": full_version
                    })

        return scan_results

    except ValueError:
        return {"error": "Invalid IP Address."}

    except Exception as e:
        return {"error": str(e)}


if __name__ == "__main__":

    ip = input("Enter Target IP: ").strip()

    if not ip:
        print("Please enter an IP Address.")

    else:
        result = scan_target(ip)

        print("\n--- Scan Result ---")
        print(result)
