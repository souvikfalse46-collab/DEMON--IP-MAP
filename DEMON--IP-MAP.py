#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DEMON--IP-MAP | Advanced IP Intelligence Utility
Author : Sougata Bhowmik
Instagram: @demon_sougata

Educational / defensive network-information utility.
IP geolocation is approximate; this tool does not identify a person's
exact home address or live GPS location.
"""

import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

# ----------------------------- BRANDING ---------------------------------
VERSION = "2.0"
AUTHOR = "Sougata Bhowmik"
INSTAGRAM = "@demon_sougata"
API_BASE = "https://ipwho.is/"
DNS_API = "https://dns.google/resolve"
RDAP_BASE = "https://rdap.org/ip/"
TIMEOUT = 15
LAST_REPORT = None

# ANSI colors (supported by modern Termux)
R = "\033[0m"
BOLD = "\033[1m"
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
BLUE = "\033[94m"
DIM = "\033[2m"


def clear():
    os.system("clear" if os.name != "nt" else "cls")


def banner():
    clear()
    print(CYAN + BOLD + r"""
 ____  _____ __  __  ___  _   _       ___ ____    __  __    _    ____
|  _ \| ____|  \/  |/ _ \| \ | |     |_ _|  _ \  |  \/  |  / \  |  _ \
| | | |  _| | |\/| | | | |  \| |      | || |_) | | |\/| | / _ \ | |_) |
| |_| | |___| |  | | |_| | |\  |      | ||  __/  | |  | |/ ___ \|  __/
|____/|_____|_|  |_|\___/|_| \_|     |___|_|     |_|  |_/_/   \_\_|
""" + R)
    print(YELLOW + BOLD + "                    DEMON--IP-MAP" + R)
    print(GREEN + BOLD + "                 ADVANCED IP INTELLIGENCE TOOL" + R)
    print(MAGENTA + "       Created by: " + AUTHOR + "  | Instagram: " + INSTAGRAM + R)
    print(CYAN + "=" * 72 + R)


def request_json(url, headers=None):
    req_headers = {"User-Agent": f"DEMON-IP-MAP/{VERSION} (educational utility)",
                   "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
        return json.loads(response.read().decode("utf-8", errors="replace"))


def get_public_ip():
    data = request_json(API_BASE)
    if not data.get("success"):
        raise RuntimeError(data.get("message", "Could not detect public IP"))
    return data["ip"]


def resolve_target(raw):
    """Return (IP address, original hostname or None)."""
    target = raw.strip()
    if not target:
        raise ValueError("Input cannot be empty.")
    if "://" in target:
        target = urllib.parse.urlparse(target).hostname or ""
    else:
        target = target.split("/")[0]
        # Strip port from hostname:port, but preserve IPv6 literals.
        if target.count(":") == 1 and not re.fullmatch(r"[0-9.]+", target):
            target = target.rsplit(":", 1)[0]
    try:
        return str(ipaddress.ip_address(target)), None
    except ValueError:
        try:
            results = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
            addresses = sorted({item[4][0] for item in results},
                               key=lambda x: (ipaddress.ip_address(x).version, x))
            if not addresses:
                raise ValueError("No IP address found for this domain.")
            return addresses[0], target
        except socket.gaierror as exc:
            raise ValueError(f"Could not resolve domain: {exc}") from exc


def ip_lookup(ip):
    data = request_json(API_BASE + urllib.parse.quote(ip, safe=":"))
    if not data.get("success"):
        raise RuntimeError(data.get("message", "IP lookup failed."))
    return data


def safe(obj, key, default="Not available"):
    if not isinstance(obj, dict):
        return default
    value = obj.get(key)
    if value is None or value == "" or value == []:
        return default
    return str(value)


def dns_lookup(domain, record_type):
    url = DNS_API + "?" + urllib.parse.urlencode(
        {"name": domain, "type": record_type}
    )
    data = request_json(url, {"Accept": "application/dns-json"})
    answers = data.get("Answer", [])
    return [f"{a.get('data', '')} (TTL: {a.get('TTL', '?')}s)" for a in answers]


def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return "No PTR record / unavailable"


def rdap_lookup(ip):
    # RDAP provides registration/network allocation data, not a person's identity.
    try:
        return request_json(RDAP_BASE + urllib.parse.quote(ip, safe=":"))
    except Exception as exc:
        return {"_error": str(exc)}


def print_section(title):
    print("\n" + CYAN + "=" * 72 + R)
    print(YELLOW + BOLD + "  " + title + R)
    print(CYAN + "=" * 72 + R)


def item(label, value, color=GREEN):
    print(f"  {CYAN}{label:<27}{R}: {color}{value}{R}")


def show_ip_report(ip, domain=None, save_as_last=True):
    global LAST_REPORT
    print(YELLOW + "\nFetching IP intelligence. Please wait..." + R)
    data = ip_lookup(ip)
    conn = data.get("connection") or {}
    tz = data.get("timezone") or {}
    currency = data.get("currency") or {}
    flag = data.get("flag") or {}

    try:
        parsed = ipaddress.ip_address(ip)
        classification = ("Public/global IP" if parsed.is_global else
                          "Private / reserved / loopback / non-global IP")
        ip_version = f"IPv{parsed.version}"
    except ValueError:
        classification, ip_version = "Unknown", "Unknown"

    report = {
        "tool": "DEMON--IP-MAP",
        "version": VERSION,
        "lookup_time_utc": datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "input_domain": domain,
        "ip": ip,
        "ip_version": ip_version,
        "classification": classification,
        "reverse_dns": reverse_dns(ip),
        "api_data": data,
    }
    if save_as_last:
        LAST_REPORT = report

    print_section("IP ADDRESS DETAILS")
    item("IP Address", safe(data, "ip"))
    item("IP Version", ip_version)
    item("Input Domain", domain or "N/A")
    item("Reverse DNS / PTR", report["reverse_dns"])

    print_section("COUNTRY & LOCATION INFORMATION")
    item("Continent", safe(data, "continent"))
    item("Continent Code", safe(data, "continent_code"))
    item("Country", safe(data, "country") + " " + safe(flag, "emoji", ""))
    item("Country Code", safe(data, "country_code"))
    item("Region / State", safe(data, "region"))
    item("Region Code", safe(data, "region_code"))
    item("City", safe(data, "city"))
    item("Postal Code", safe(data, "postal"))
    item("Capital", safe(data, "capital"))
    item("Latitude", safe(data, "latitude"))
    item("Longitude", safe(data, "longitude"))
    item("EU Member", safe(data, "is_eu"))
    item("Calling Code", safe(data, "calling_code"))
    item("Bordering Countries", safe(data, "borders"))

    print_section("ISP, ORGANIZATION & NETWORK")
    item("ISP", safe(conn, "isp"))
    item("Organization", safe(conn, "org"))
    item("ASN", safe(conn, "asn"))
    item("Network Domain", safe(conn, "domain"))
    item("Connection Type", safe(conn, "type"))

    print_section("TIMEZONE & CURRENCY")
    item("Timezone", safe(tz, "id"))
    item("Timezone Abbreviation", safe(tz, "abbr"))
    item("UTC Offset (seconds)", safe(tz, "offset"))
    item("Daylight Saving", safe(tz, "is_dst"))
    item("Local Time (API)", safe(tz, "current_time"))
    item("Currency", safe(currency, "name"))
    item("Currency Code", safe(currency, "code"))
    item("Currency Symbol", safe(currency, "symbol"))

    print_section("MAP & CLASSIFICATION")
    lat, lon = data.get("latitude"), data.get("longitude")
    if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
        map_url = f"https://www.google.com/maps?q={lat},{lon}"
    else:
        map_url = "Coordinates unavailable"
    item("Google Maps URL", map_url, YELLOW)
    item("IP Classification", classification, YELLOW)
    print(YELLOW + "\n  NOTE: IP location is approximate. It may represent an ISP gateway,"
          "\n  VPN/proxy exit, mobile carrier gateway, hosting provider or anycast node."
          "\n  It cannot identify a person's exact home address or live GPS position." + R)
    return report


def domain_tools(domain):
    print_section("DNS RECORD LOOKUP")
    print(f"  Domain: {domain}")
    for record in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
        try:
            answers = dns_lookup(domain, record)
            print(f"\n  {YELLOW}{record} RECORDS{R}")
            if answers:
                for answer in answers[:15]:
                    print(f"    {GREEN}{answer}{R}")
            else:
                print(f"    {DIM}No records returned{R}")
        except Exception as exc:
            print(f"    {RED}{record}: lookup unavailable ({exc}){R}")


def bulk_lookup():
    print_section("BULK IP LOOKUP")
    print("Enter IP addresses separated by commas (maximum 10).")
    raw = input(CYAN + "\nIP list: " + R).strip()
    targets = [x.strip() for x in raw.split(",") if x.strip()]
    if not targets:
        print(RED + "No IP addresses entered." + R)
        return
    if len(targets) > 10:
        print(YELLOW + "Only the first 10 entries will be processed." + R)
        targets = targets[:10]
    results = []
    for target in targets:
        try:
            ip = str(ipaddress.ip_address(target))
            print(YELLOW + f"\nLooking up {ip}..." + R)
            data = ip_lookup(ip)
            results.append({"ip": ip, "country": data.get("country"),
                            "region": data.get("region"), "city": data.get("city"),
                            "isp": (data.get("connection") or {}).get("isp"),
                            "asn": (data.get("connection") or {}).get("asn")})
            item("Country", safe(data, "country"))
            item("Region / City", safe(data, "region") + " / " + safe(data, "city"))
            item("ISP", safe(data.get("connection") or {}, "isp"))
        except Exception as exc:
            print(RED + f"  {target}: {exc}" + R)
            results.append({"input": target, "error": str(exc)})
        time.sleep(0.4)  # gentle pacing for public API
    export_report({"tool": "DEMON--IP-MAP bulk", "results": results})


def export_report(report=None):
    if report is None:
        report = LAST_REPORT
    if not report:
        print(RED + "No report available. Run a lookup first." + R)
        return
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    print("\n" + YELLOW + "Export format: 1) JSON  2) TXT  3) Both" + R)
    choice = input(CYAN + "Choose: " + R).strip()
    base = f"demon_ip_map_report_{stamp}"
    try:
        if choice in ("1", "3"):
            with open(base + ".json", "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            print(GREEN + f"Saved {base}.json" + R)
        if choice in ("2", "3"):
            with open(base + ".txt", "w", encoding="utf-8") as f:
                f.write("DEMON--IP-MAP REPORT\n")
                f.write(json.dumps(report, indent=2, ensure_ascii=False))
                f.write("\n\nWARNING: IP geolocation is approximate.\n")
            print(GREEN + f"Saved {base}.txt" + R)
        if choice not in ("1", "2", "3"):
            print(RED + "Invalid export choice." + R)
    except OSError as exc:
        print(RED + f"Could not save report: {exc}" + R)


def rdap_menu():
    global LAST_REPORT
    print_section("WHOIS / RDAP NETWORK REGISTRATION")
    raw = input(CYAN + "Enter IP address: " + R).strip()
    try:
        ip = str(ipaddress.ip_address(raw))
        data = rdap_lookup(ip)
        if "_error" in data:
            raise RuntimeError(data["_error"])
        item("IP", ip)
        item("Handle", safe(data, "handle"))
        item("Name", safe(data, "name"))
        item("Type", safe(data, "type"))
        item("Country", safe(data, "country"))
        item("Start Address", safe(data, "startAddress"))
        item("End Address", safe(data, "endAddress"))
        item("IP Version", safe(data, "ipVersion"))
        print(YELLOW + "\nRDAP entities/events may contain registry contact or abuse-reporting"
              "\ninformation. They do not identify the end user of an IP." + R)
        LAST_REPORT = {"tool": "DEMON--IP-MAP RDAP", "ip": ip, "rdap": data}
    except Exception as exc:
        print(RED + f"RDAP lookup failed: {exc}" + R)


def about():
    print_section("ABOUT / REQUIREMENTS")
    item("Tool", "DEMON--IP-MAP")
    item("Version", VERSION)
    item("Author", AUTHOR)
    item("Instagram", INSTAGRAM)
    item("Python", "3.8 or newer recommended")
    item("Dependencies", "Python standard library only")
    item("Internet", "Required")
    item("Root access", "Not required")
    item("Providers", "ipwho.is, Google DNS, rdap.org")
    print(YELLOW + "\nUse only for lawful, educational and defensive purposes."
          "\nPublic APIs have usage limits and their data can be incomplete or outdated." + R)


def pause():
    input("\nPress Enter to return to the main menu...")


def main():
    while True:
        banner()
        print(GREEN + BOLD + """
 [1] Check my public IP information
 [2] Check another IP / website
 [3] DNS records lookup (A, AAAA, MX, NS, TXT, CNAME)
 [4] WHOIS / RDAP network information
 [5] Bulk IP lookup (up to 10 IPs)
 [6] Export last report (JSON / TXT)
 [7] About & requirements
 [8] Exit
""" + R)
        choice = input(CYAN + "[DEMON] Enter your choice: " + R).strip()
        try:
            if choice == "1":
                ip = get_public_ip()
                show_ip_report(ip)
                pause()
            elif choice == "2":
                raw = input(CYAN + "\nEnter IP / domain / website URL: " + R)
                ip, domain = resolve_target(raw)
                show_ip_report(ip, domain)
                pause()
            elif choice == "3":
                domain = input(CYAN + "\nEnter domain (example.com): " + R).strip()
                if "://" in domain:
                    domain = urllib.parse.urlparse(domain).hostname or ""
                domain = domain.split("/")[0]
                if not domain or " " in domain:
                    raise ValueError("Enter a valid domain name.")
                domain_tools(domain)
                pause()
            elif choice == "4":
                rdap_menu()
                pause()
            elif choice == "5":
                bulk_lookup()
                pause()
            elif choice == "6":
                export_report()
                pause()
            elif choice == "7":
                about()
                pause()
            elif choice == "8":
                print(GREEN + "\nThank you for using DEMON--IP-MAP!" + R)
                break
            else:
                print(RED + "Invalid option. Choose 1-8." + R)
                pause()
        except KeyboardInterrupt:
            print(YELLOW + "\nOperation cancelled by user." + R)
            pause()
        except Exception as exc:
            print(RED + f"\n[ERROR] {exc}" + R)
            pause()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n" + YELLOW + "DEMON--IP-MAP closed." + R)
        sys.exit(0)
