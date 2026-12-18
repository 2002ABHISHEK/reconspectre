#!/usr/bin/env python3
"""
ReconSpectre - Research-Integrated Reconnaissance Framework
Single-file interactive CMD tool.

Legal / ethical use only: run this against domains and hosts you own or are
explicitly authorized to test. Unauthorized scanning may be illegal in your
jurisdiction (e.g. CFAA in the US, Computer Misuse Act in the UK).
"""

import os
import sys
import json
import socket
import subprocess
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError

# =====================================================================
# CONFIG
# =====================================================================

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "api", "test", "dev", "admin", "portal", "vpn",
    "staging", "blog", "ns1", "ns2", "shop", "static", "secure",
    "webmail", "smtp", "cpanel", "beta", "demo", "office", "gw", "mx",
]

MAX_THREADS = 50
DEFAULT_PORT_START = 1
DEFAULT_PORT_END = 1000

RESULTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")


# =====================================================================
# HELPER: run system commands
# =====================================================================

def run_command(command):
    try:
        return subprocess.check_output(command, stderr=subprocess.STDOUT, text=True)
    except subprocess.CalledProcessError as e:
        return e.output
    except Exception as e:
        return f"Error running {' '.join(command)}: {e}"


# =====================================================================
# WHOIS / DNS / PORTS
# =====================================================================

def whois_lookup(domain):
    print("\n[WHOIS Information]")
    output = run_command(["whois", domain])
    print(output)
    return output


def dns_records(domain):
    print("\n[DNS Records via dig]")
    records = {}
    for record_type in ["A", "AAAA", "MX", "NS", "TXT"]:
        print(f"\n--- {record_type} Records ---")
        out = run_command(["dig", domain, record_type, "+short"])
        print(out)
        records[record_type] = out.strip().splitlines()
    return records


def nslookup(domain):
    print("\n[DNS Lookup via nslookup]")
    output = run_command(["nslookup", domain])
    print(output)
    return output


def get_ip(host):
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return None


def port_scan(ip, start=DEFAULT_PORT_START, end=DEFAULT_PORT_END):
    print(f"\n[Advanced Port Scan] {ip} ports {start}-{end}")
    open_ports = []

    def scan_port(port):
        try:
            s = socket.socket()
            s.settimeout(0.3)
            s.connect((ip, port))
            return port
        except Exception:
            return None
        finally:
            try:
                s.close()
            except Exception:
                pass

    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        futures = {executor.submit(scan_port, p): p for p in range(start, end + 1)}
        for future in as_completed(futures):
            port = future.result()
            if port is not None:
                print(f"Port {port} OPEN")
                open_ports.append(port)

    if not open_ports:
        print("No open ports found in given range.")

    return sorted(open_ports)


# =====================================================================
# SUBDOMAIN ENUM: PASSIVE (crt.sh)
# =====================================================================

def passive_subdomains_crtsh(domain):
    print("\n[Subdomain Enumeration - crt.sh passive]")
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    headers = {"User-Agent": "ReconSpectre/2.0"}

    subdomains = set()

    try:
        req = Request(url, headers=headers)
        with urlopen(req, timeout=20) as resp:
            data = resp.read().decode("utf-8", errors="ignore")
        try:
            records = json.loads(data)
        except json.JSONDecodeError:
            data_fixed = "[" + data.replace("}{", "},{") + "]"
            records = json.loads(data_fixed)

        for entry in records:
            for key in ("name_value", "common_name"):
                if key in entry:
                    names = str(entry[key]).split("\n")
                    for n in names:
                        n = n.strip().lower()
                        if n.endswith(domain.lower()):
                            subdomains.add(n)
        if subdomains:
            for s in sorted(subdomains):
                print(s)
        else:
            print("No subdomains found from crt.sh.")
    except (URLError, HTTPError, TimeoutError, Exception) as e:
        print(f"crt.sh lookup failed: {e}")

    return subdomains


# =====================================================================
# SUBDOMAIN ENUM: ZONE TRANSFER (AXFR)
# =====================================================================

def ns_servers(domain):
    out = run_command(["dig", domain, "NS", "+short"])
    servers = set()
    for line in out.splitlines():
        line = line.strip()
        if line:
            servers.add(line.rstrip('.'))
    return list(servers)


def zone_transfer_subdomains(domain):
    print("\n[Subdomain Enumeration - DNS Zone Transfer (AXFR)]")
    subs = set()
    nameservers = ns_servers(domain)

    if not nameservers:
        print("No NS servers found or dig not available.")
        return subs

    for ns in nameservers:
        print(f"[*] Trying AXFR from NS: {ns}")
        out = run_command(["dig", domain, "@" + ns, "AXFR"])
        if "Transfer failed" in out or "refused" in out.lower() or "failed" in out.lower():
            print(f"  AXFR from {ns} not allowed.")
            continue
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 1:
                host = parts[0].rstrip(".")
                if host.endswith(domain) and host != domain:
                    subs.add(host.lower())
        if subs:
            print(f"  AXFR from {ns} succeeded; collected subdomains.")
    if not subs:
        print("No subdomains found via AXFR (likely disabled).")

    return subs


# =====================================================================
# SUBDOMAIN ENUM: BRUTE FORCE
# =====================================================================

def brute_force_subdomains(domain, base_wordlist=None):
    print("\n[Subdomain Enumeration - Brute Force]")
    if base_wordlist is None:
        base_wordlist = COMMON_SUBDOMAINS

    candidates = [f"{w.strip().lower()}.{domain}".strip() for w in base_wordlist if w.strip()]
    found = set()

    def resolve_host(host):
        ip = get_ip(host)
        if ip:
            return (host, ip)
        return None

    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        futures = {executor.submit(resolve_host, h): h for h in candidates}
        for future in as_completed(futures):
            result = future.result()
            if result:
                host, ip = result
                print(f"Found: {host} -> {ip}")
                found.add(host.lower())

    if not found:
        print("No subdomains found via brute force wordlist.")

    return found


# =====================================================================
# MASTER SUBDOMAIN ENUM (hybrid)
# =====================================================================

def enumerate_subdomains(domain):
    all_subs = set()

    subs_crt = passive_subdomains_crtsh(domain)
    all_subs.update(subs_crt)

    subs_axfr = zone_transfer_subdomains(domain)
    all_subs.update(subs_axfr)

    subs_brute = brute_force_subdomains(domain)
    all_subs.update(subs_brute)

    print("\n[Subdomain Enumeration - Summary]")
    if all_subs:
        for s in sorted(all_subs):
            print(s)
        print(f"\nTotal unique subdomains found: {len(all_subs)}")
    else:
        print("No subdomains found by any method.")

    return all_subs


# =====================================================================
# BANNER
# =====================================================================

def banner():
    print(f"""
================================================================================================================================

   ░█████████                                                ░██████                                       ░██                        
   ░██     ░██                                              ░██   ░██                                      ░██                        
   ░██     ░██  ░███████   ░███████   ░███████  ░████████  ░██         ░████████   ░███████   ░███████  ░████████ ░██░████  ░███████  
   ░█████████  ░██    ░██ ░██    ░██ ░██    ░██ ░██    ░██  ░████████  ░██    ░██ ░██    ░██ ░██    ░██    ░██    ░███     ░██    ░██ 
   ░██   ░██   ░█████████ ░██        ░██    ░██ ░██    ░██         ░██ ░██    ░██ ░█████████ ░██           ░██    ░██      ░█████████ 
   ░██    ░██  ░██        ░██    ░██ ░██    ░██ ░██    ░██  ░██   ░██  ░███   ░██ ░██        ░██    ░██    ░██    ░██      ░██        
   ░██     ░██  ░███████   ░███████   ░███████  ░██    ░██   ░██████   ░██░█████   ░███████   ░███████      ░████ ░██       ░███████  
                                                                       ░██                                                            
                                                                       ░██                                                            
                                                                                                                                      

    ReconSpectre v2.0  |  OSINT & Attack Surface Mapping Tool
    Scan Time: {datetime.now()}
    =================================================================================================================================
    """)


# =====================================================================
# INTERFACE UTILITIES
# =====================================================================

def clear():
    os.system("cls" if os.name == "nt" else "clear")


def pause():
    input("\nPress Enter to continue...")


def ensure_results_dir():
    os.makedirs(RESULTS_DIR, exist_ok=True)


def ask_save(target, data, label):
    """Ask the user at the END of a module whether to save results."""
    choice = input("\nSave results to file? (y/n): ").strip().lower()
    if choice != "y":
        print("[*] Results not saved.")
        return None
    ensure_results_dir()
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = target.replace(".", "_")
    path = os.path.join(RESULTS_DIR, f"{label}_{safe_target}_{ts}.json")
    with open(path, "w") as f:
        json.dump(data, f, indent=2, default=list)
    print(f"[+] Results saved to: {path}")
    return path


def print_header(title):
    width = 80
    print("=" * width)
    print(title.center(width))
    print("=" * width)


def main_menu_banner(target):
    clear()
    print("=" * 80)
    print("        ReconSpectre - Research-Integrated Reconnaissance Framework".ljust(80))
    print("                         Live CMD Interface".ljust(80))
    print("=" * 80)
    print("        OSINT * Attack Surface Mapping * Security Research")
    print("=" * 80)
    print(f"\nTARGET: {target if target else '(not set)'}\n")
    print("  +------------------------------------------------------------------+")
    print("  |  RECONNAISSANCE MODULES                                          |")
    print("  +------------------------------------------------------------------+")
    print("  |  [1] SUBDOMAIN ENUMERATION                                       |")
    print("  |  [2] INFORMATION GATHERING - WHOIS / DNS / NSLOOKUP              |")
    print("  |  [3] PORT SCAN                                                   |")
    print("  |  [4] FULL RECON                                                  |")
    print("  |  [5] HELP / COMMAND REFERENCE                                    |")
    print("  |  [6] CHANGE TARGET                                               |")
    print("  |  [7] EXIT                                                        |")
    print("  +------------------------------------------------------------------+")


def get_target():
    while True:
        t = input("\nEnter target domain (e.g. example.com): ").strip()
        if t:
            return t
        print("[!] Domain cannot be empty.")


def confirm_authorization(target):
    print(f"\n[!] You are about to run reconnaissance against: {target}")
    ans = input("    Confirm you own this domain or have written authorization to test it (y/n): ").strip().lower()
    return ans == "y"


# =====================================================================
# [1] SUBDOMAIN ENUMERATION MENU
# =====================================================================

def menu_subdomains(target):
    clear()
    print_header("[1] SUBDOMAIN ENUMERATION")
    print("""
[1] Passive-only  - Certificate Transparency (crt.sh)
[2] Active-only   - DNS brute force
[3] Hybrid        - crt.sh + AXFR + brute force
[4] Back
""")
    choice = input("ReconSpectre/subdomains> ").strip()

    if choice == "1":
        subs = passive_subdomains_crtsh(target)
        ask_save(target, sorted(subs), "subdomains_passive")
    elif choice == "2":
        subs = brute_force_subdomains(target)
        ask_save(target, sorted(subs), "subdomains_bruteforce")
    elif choice == "3":
        subs = enumerate_subdomains(target)
        ask_save(target, sorted(subs), "subdomains_hybrid")
    elif choice == "4":
        return
    else:
        print("[!] Invalid selection.")

    pause()


# =====================================================================
# [2] INFORMATION GATHERING MENU
# =====================================================================

def menu_info_gathering(target):
    clear()
    print_header("[2] INFORMATION GATHERING")
    print("""
[1] WHOIS
[2] DNS Records - A / AAAA / MX / NS / TXT
[3] NSLOOKUP
[4] WHOIS + DNS + NSLOOKUP
[5] Back
""")
    choice = input("ReconSpectre/info> ").strip()

    if choice == "1":
        out = whois_lookup(target)
        ask_save(target, {"whois": out}, "whois")
    elif choice == "2":
        recs = dns_records(target)
        ask_save(target, recs, "dns_records")
    elif choice == "3":
        out = nslookup(target)
        ask_save(target, {"nslookup": out}, "nslookup")
    elif choice == "4":
        out_whois = whois_lookup(target)
        recs = dns_records(target)
        out_nslookup = nslookup(target)
        ask_save(target, {"whois": out_whois, "dns": recs, "nslookup": out_nslookup}, "info_combined")
    elif choice == "5":
        return
    else:
        print("[!] Invalid selection.")

    pause()


# =====================================================================
# [3] PORT SCAN MENU
# =====================================================================

def menu_port_scan(target):
    clear()
    print_header("[3] PORT SCANNING")
    print("""
[1] Quick scan     - 1-1000
[2] Web range      - 80-443
[3] Extended       - 1-5000
[4] Custom range
[5] Back
""")
    choice = input("ReconSpectre/portscan> ").strip()

    if choice == "5":
        return
    if choice not in ("1", "2", "3", "4"):
        print("[!] Invalid selection.")
        pause()
        return

    ip = get_ip(target)
    if not ip:
        print(f"[!] Could not resolve IP for {target}. Skipping port scan.")
        pause()
        return

    print(f"[+] Resolved {target} -> {ip}")

    if choice == "1":
        start, end = 1, 1000
    elif choice == "2":
        start, end = 80, 443
    elif choice == "3":
        start, end = 1, 5000
    else:
        try:
            start = int(input("Start port: ").strip())
            end = int(input("End port: ").strip())
            if start < 1 or end > 65535 or start > end:
                raise ValueError
        except ValueError:
            print("[!] Invalid port range.")
            pause()
            return

    open_ports = port_scan(ip, start, end)
    ask_save(target, {"ip": ip, "range": [start, end], "open_ports": open_ports}, "portscan")
    pause()


# =====================================================================
# [4] FULL RECON PIPELINE
# =====================================================================

def full_recon(target):
    clear()
    print_header("[4] FULL RECON")
    print(f"\nTarget: {target}")
    print("""
Execution order:
  1) Subdomain enumeration
  2) WHOIS + DNS + NSLOOKUP
  3) Resolve main domain IP
  4) Port scan
  5) Summary
  6) Save results
""")
    if not confirm_authorization(target):
        print("\n[!] Authorization not confirmed. Aborting full recon.")
        pause()
        return

    results = {"target": target, "timestamp": datetime.now().isoformat()}

    print_header("STEP 1/4 - SUBDOMAIN ENUMERATION")
    subs = enumerate_subdomains(target)
    results["subdomains"] = sorted(subs)

    print_header("STEP 2/4 - WHOIS / DNS / NSLOOKUP")
    results["whois"] = whois_lookup(target)
    results["dns"] = dns_records(target)
    results["nslookup"] = nslookup(target)

    print_header("STEP 3/4 - RESOLVE MAIN DOMAIN IP")
    ip = get_ip(target)
    results["resolved_ip"] = ip

    print_header("STEP 4/4 - PORT SCAN")
    if ip:
        print(f"[+] Resolved IP for {target}: {ip}")
        open_ports = port_scan(ip, DEFAULT_PORT_START, DEFAULT_PORT_END)
        results["open_ports"] = open_ports
    else:
        print("[!] IP resolution failed; skipping port scan.")
        results["open_ports"] = []

    print_header("SUMMARY")
    print(f"Target domain      : {target}")
    print(f"Resolved IP        : {ip if ip else 'N/A'}")
    print(f"Subdomains found   : {len(subs)}")
    print(f"Open ports found   : {len(results['open_ports'])}")
    if results["open_ports"]:
        print(f"  -> {results['open_ports']}")

    ask_save(target, results, "full_recon")
    pause()


# =====================================================================
# [5] HELP / COMMAND REFERENCE
# =====================================================================

HELP_TEXT = """
================================================================================
                         COMMAND REFERENCE
================================================================================

[1] SUBDOMAIN ENUMERATION
    1. Passive-only  - Queries Certificate Transparency logs via crt.sh.
                        No packets sent to the target; purely OSINT.
    2. Active-only   - DNS brute force against a built-in wordlist of
                        common subdomain prefixes using threaded lookups.
    3. Hybrid        - Combines crt.sh, DNS zone transfer (AXFR) attempts
                        against discovered nameservers, and brute force.

[2] INFORMATION GATHERING
    1. WHOIS         - Runs the system `whois` command against the domain.
    2. DNS Records   - Runs `dig` for A / AAAA / MX / NS / TXT records.
    3. NSLOOKUP      - Runs the system `nslookup` command.
    4. Combined      - Runs all three above in sequence.

[3] PORT SCAN
    1. Quick scan    - TCP connect scan, ports 1-1000.
    2. Web range     - TCP connect scan, ports 80-443.
    3. Extended      - TCP connect scan, ports 1-5000.
    4. Custom range  - You supply start and end ports (1-65535).
    Uses a threaded TCP connect() scan (MAX_THREADS=50, 0.3s timeout
    per port). This is a connect scan, not a stealth/SYN scan.

[4] FULL RECON
    Runs the complete pipeline in order:
      Subdomain enumeration -> WHOIS/DNS/NSLOOKUP -> resolve IP ->
      port scan (default range) -> summary -> ask to save.
    Requires typed authorization confirmation before running.

[6] CHANGE TARGET
    Lets you switch to a new domain without restarting the program.

SAVING RESULTS
    Every module asks "Save results to file? (y/n)" once it finishes.
    Saved files are written as JSON under ./results/, named with the
    module, target domain, and a timestamp.

REQUIREMENTS
    System tools: whois, dig (dnsutils), nslookup
    Python: standard library only (socket, subprocess, urllib, json,
    concurrent.futures)

LEGAL / ETHICAL USE
    Only run this tool against domains and infrastructure you own or
    have explicit written authorization to test. Unauthorized port
    scanning, subdomain enumeration, or zone transfer attempts against
    systems you do not control may violate computer misuse laws in
    your jurisdiction (e.g. the CFAA in the US, Computer Misuse Act in
    the UK). This tool is intended for authorized security research,
    bug bounty programs with defined scope, and administration of your
    own infrastructure.
================================================================================
"""


def menu_help():
    clear()
    print(HELP_TEXT)
    pause()


# =====================================================================
# MAIN LOOP
# =====================================================================

def main():
    banner()
    target = sys.argv[1].strip() if len(sys.argv) > 1 else None
    if not target:
        target = get_target()

    while True:
        main_menu_banner(target)
        choice = input("ReconSpectre> ").strip()

        if choice == "1":
            menu_subdomains(target)
        elif choice == "2":
            menu_info_gathering(target)
        elif choice == "3":
            menu_port_scan(target)
        elif choice == "4":
            full_recon(target)
        elif choice == "5":
            menu_help()
        elif choice == "6":
            target = get_target()
        elif choice == "7":
            print("\nExiting ReconSpectre. Stay authorized, stay legal.\n")
            sys.exit(0)
        else:
            print("[!] Invalid selection.")
            pause()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Interrupted by user. Exiting.")
        sys.exit(0)
