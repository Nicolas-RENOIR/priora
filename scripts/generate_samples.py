#!/usr/bin/env python3
"""Génère le jeu d'exemple FICTIF de data/samples/.

Organisation imaginaire « Ardoise Logistique », 21 hôtes sur les plages de
documentation RFC 5737 (192.0.2.0/24 et 198.51.100.0/24), noms en
``.ardoise.example`` (RFC 2606). Les identifiants CVE sont réels ; les OID
OpenVAS, Result ID et Task ID sont inventés. La structure des fichiers reprend
celle des exports réels de tests/fixtures/openvas/.

Deux scans à des dates différentes permettent de tester la comparaison
(nouvelles / persistantes / corrigées) : un hôte n'est présent que dans le
premier scan (non rescanné), un hôte n'apparaît que dans le second.

Usage : python scripts/generate_samples.py   (déterministe, graine fixe)
"""

from __future__ import annotations

import csv
import random
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "samples"
RNG = random.Random(20261209)

HEADER_V1 = [
    "IP", "Hostname", "Port", "Port Protocol", "CVSS", "Severity", "Solution Type", "NVT Name",
    "Summary", "Specific Result", "NVT OID", "CVEs", "Task ID", "Task Name", "Timestamp",
    "Result ID", "Impact", "Solution", "Affected Software/OS", "Vulnerability Insight",
    "Vulnerability Detection Method", "Product Detection Result", "BIDs", "CERTs",
    "Other References",
]
# Export récent : QoD + colonnes EPSS (ignorées par Priora)
HEADER_V2 = [*HEADER_V1[:6], "QoD", *HEADER_V1[6:],
             "Max Severity EPSS score", "Max Severity EPSS percentile"]


def _windows_cumulative_cves() -> list[str]:
    """Liste réelle de 93 CVE d'un correctif cumulatif Windows (KB5062557).

    Reprise de la fixture report_detail_v2.csv pour reproduire le cas
    « une détection = ~90 CVE ».
    """
    path = ROOT / "tests" / "fixtures" / "openvas" / "report_detail_v2.csv"
    with path.open(encoding="utf-8-sig", newline="") as fh:
        row = next(csv.DictReader(fh))
    return [c.strip() for c in row["CVEs"].split(",") if c.strip()]


@dataclass(frozen=True)
class Vuln:
    name: str
    cvss: float
    cves: tuple[str, ...] = ()
    port: str = ""
    proto: str = "tcp"
    sol_type: str = "VendorFix"
    solution: str = "Update to the latest version provided by the vendor."
    installed: str = ""
    fixed: str = ""
    result: str = ""

    @property
    def severity(self) -> str:
        if self.cvss == 0:
            return "Log"
        if self.cvss >= 7:
            return "High"
        if self.cvss >= 4:
            return "Medium"
        return "Low"


WIN_KB = tuple(_windows_cumulative_cves())

V: dict[str, Vuln] = {
    # --- détections génériques, souvent sans CVE -----------------------------
    "tcp_ts": Vuln("TCP Timestamps Information Disclosure", 2.6, sol_type="Mitigation",
                   solution="Disable TCP timestamps (net.ipv4.tcp_timestamps = 0).",
                   result="It was detected that the host implements RFC1323/RFC7323.\n\n"
                          "Packet 1: 1912048204\nPacket 2: 1912049513\n"),
    "icmp_ts": Vuln("ICMP Timestamp Reply Information Disclosure", 2.1, ("CVE-1999-0524",),
                    sol_type="Mitigation", solution="Disable ICMP timestamp responses."),
    "ssh_weak_enc": Vuln("Weak Encryption Algorithm(s) Supported (SSH)", 4.3, port="22",
                         sol_type="Mitigation", solution="Disable the reported weak encryption algorithm(s).",
                         result="The remote SSH server supports the following weak "
                                "client-to-server encryption algorithm(s):\n\naes128-cbc\naes256-cbc\n"),
    "ssh_weak_mac": Vuln("Weak MAC Algorithm(s) Supported (SSH)", 2.6, port="22", sol_type="Mitigation",
                         solution="Disable the reported weak MAC algorithm(s).",
                         result="hmac-md5\nhmac-sha1-96\n"),
    "ssh_terrapin": Vuln("SSH Prefix Truncation Vulnerability (Terrapin Attack)", 5.9,
                         ("CVE-2023-48795",), port="22",
                         solution="Update the SSH server or disable chacha20-poly1305 and *-etm MACs."),
    "tls_deprecated": Vuln("SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection", 4.3,
                           ("CVE-2011-3389", "CVE-2015-0204"), port="443", sol_type="Mitigation",
                           solution="Disable TLSv1.0 and TLSv1.1 and enable TLSv1.2+."),
    "sweet32": Vuln("SSL/TLS: Report Vulnerable Cipher Suites for HTTPS", 7.5, ("CVE-2016-2183",),
                    port="443", sol_type="Mitigation",
                    solution="Disable 64-bit block ciphers (3DES, IDEA).",
                    result="'Vulnerable' cipher suites accepted by this service via the TLSv1.2 "
                           "protocol:\n\nTLS_RSA_WITH_3DES_EDE_CBC_SHA (SWEET32)\n"),
    "cert_expired": Vuln("SSL/TLS: Certificate Expired", 5.0, port="443", sol_type="Mitigation",
                         solution="Replace the SSL/TLS certificate by a new one."),
    "cert_weak_sig": Vuln("SSL/TLS: Certificate Signed Using A Weak Signature Algorithm", 4.0,
                          port="443", sol_type="Mitigation",
                          solution="Replace the certificate with one signed using SHA-256 or better."),
    "dh_weak": Vuln("SSL/TLS: Diffie-Hellman Key Exchange Insufficient DH Group Strength "
                    "Vulnerability", 4.0, port="443", sol_type="Workaround",
                    solution="Deploy (Ephemeral) Elliptic-Curve Diffie-Hellman (ECDHE) or use a "
                             "2048-bit or stronger Diffie-Hellman group."),
    "http_cleartext": Vuln("Cleartext Transmission of Sensitive Information via HTTP", 4.8,
                           port="80", sol_type="Workaround",
                           solution="Enforce the transmission of sensitive data via an encrypted "
                                    "SSL/TLS connection.",
                           result="The following input fields were identified (URL:input name):\n\n"
                                  "http://host/login:password\n"),
    "default_creds_http": Vuln("HTTP Brute Force Logins With Default Credentials Reporting", 9.0,
                               port="80", sol_type="Mitigation",
                               solution="Change the password as soon as possible.",
                               result="It was possible to login with the following credentials "
                                      "(<User>:<Password>)\n\nadmin:admin\n"),
    "default_creds_ssh": Vuln("SSH Brute Force Logins With Default Credentials Reporting", 9.0,
                              port="22", sol_type="Mitigation",
                              solution="Change the password as soon as possible.",
                              result="It was possible to login with the following credentials "
                                     "<User>:<Password>\n\nroot:root\n"),
    "os_eol": Vuln("OS End Of Life Detection", 10.0, sol_type="Mitigation",
                   solution="Upgrade the Operating System on the remote host to a version which is "
                            "still supported and receiving security updates by the vendor.",
                   result="The \"Microsoft Windows Server 2008 R2\" Operating System on the remote "
                          "host has reached the end of life.\n\nEOL date: 2020-01-14\n"),
    "anon_ftp": Vuln("Anonymous FTP Login Reporting", 6.4, ("CVE-1999-0497",), port="21",
                     sol_type="Mitigation", solution="If you do not want to share files, you should "
                                                     "disable anonymous logins."),
    "ftp_cleartext": Vuln("FTP Unencrypted Cleartext Login", 4.8, port="21", sol_type="Mitigation",
                          solution="Enable FTPS or enforce the connection via the 'AUTH TLS' command."),
    "telnet": Vuln("Telnet Unencrypted Cleartext Login", 4.8, port="23", sol_type="Mitigation",
                   solution="Replace Telnet with a protocol like SSH which supports encrypted "
                            "connections."),
    "vnc_noauth": Vuln("VNC Server Unauthenticated Access", 10.0, port="5900", sol_type="Mitigation",
                       solution="Configure a password for the VNC server and restrict access."),
    "snmp_public": Vuln("Report default community names of the SNMP Agent", 7.5,
                        ("CVE-1999-0517",), port="161", proto="udp", sol_type="Workaround",
                        solution="Disable the SNMP service or change the default community names.",
                        result="SNMP Agent responded as expected when using the following "
                               "community name:\n\npublic\n"),
    "rdp_nla": Vuln("Microsoft Remote Desktop Protocol (RDP) Network Level Authentication (NLA) "
                    "Missing", 4.8, port="3389", sol_type="Mitigation",
                    solution="Enable Network Level Authentication (NLA)."),
    "smb_v1": Vuln("Microsoft Windows SMBv1 Protocol Enabled", 5.0, port="445",
                   sol_type="Mitigation", solution="Disable the SMBv1 protocol."),
    "jquery": Vuln("jQuery < 3.5.0 Multiple XSS Vulnerabilities", 6.1,
                   ("CVE-2020-11022", "CVE-2020-11023"), port="443",
                   installed="3.4.1", fixed="3.5.0"),
    "jquery_old": Vuln("jQuery < 3.4.0 Multiple Vulnerabilities", 6.1,
                       ("CVE-2019-11358", "CVE-2015-9251"), port="443",
                       installed="1.12.4", fixed="3.4.0"),
    "jqueryui": Vuln("jQuery UI < 1.13.0 XSS Vulnerability", 6.1, ("CVE-2021-41184",), port="443",
                     installed="1.12.1", fixed="1.13.0"),
    "bootstrap": Vuln("Bootstrap < 3.4.1, 4.x < 4.3.1 XSS Vulnerability", 6.1, ("CVE-2019-8331",),
                      port="443", installed="3.3.7", fixed="3.4.1"),
    # --- Apache / PHP / nginx -------------------------------------------------
    "apache_traversal": Vuln("Apache HTTP Server 2.4.49 - 2.4.50 Path Traversal and RCE", 9.8,
                             ("CVE-2021-41773", "CVE-2021-42013"), port="80",
                             installed="2.4.49", fixed="2.4.51"),
    "apache_traversal_active": Vuln("Apache HTTP Server 2.4.49 Path Traversal (CVE-2021-41773) - "
                                    "Active Check", 7.5, ("CVE-2021-41773",), port="80",
                                    result="By doing the following HTTP request:\n\n"
                                           "GET /cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd\n\n"
                                           "it was possible to read the file /etc/passwd.\n"),
    "apache_multi_2021": Vuln("Apache HTTP Server < 2.4.48 Multiple Vulnerabilities", 9.8,
                              ("CVE-2021-26691", "CVE-2021-26690", "CVE-2020-13950",
                               "CVE-2021-30641", "CVE-2021-31618", "CVE-2020-35452"),
                              port="80", installed="2.4.46", fixed="2.4.48"),
    "apache_ssrf": Vuln("Apache HTTP Server <= 2.4.48 mod_proxy SSRF Vulnerability", 9.0,
                        ("CVE-2021-40438",), port="80", installed="2.4.46", fixed="2.4.49"),
    "apache_2023": Vuln("Apache HTTP Server < 2.4.58 Multiple Vulnerabilities", 7.5,
                        ("CVE-2023-31122", "CVE-2023-45802", "CVE-2023-43622"), port="443",
                        installed="2.4.57", fixed="2.4.58"),
    "apache_2024a": Vuln("Apache HTTP Server < 2.4.59 Multiple Vulnerabilities", 7.5,
                         ("CVE-2024-27316", "CVE-2024-24795", "CVE-2023-38709"), port="443",
                         installed="2.4.58", fixed="2.4.59"),
    "apache_2024b": Vuln("Apache HTTP Server < 2.4.60 Multiple Vulnerabilities", 9.1,
                         ("CVE-2024-38474", "CVE-2024-38475", "CVE-2024-38476", "CVE-2024-38477",
                          "CVE-2024-39573", "CVE-2024-38472", "CVE-2024-40898"), port="443",
                         installed="2.4.59", fixed="2.4.62"),
    "php_cgi": Vuln("PHP < 8.1.29, 8.2.x < 8.2.20, 8.3.x < 8.3.8 Argument Injection "
                    "(CVE-2024-4577) - Windows", 9.8, ("CVE-2024-4577",), port="443",
                    installed="8.2.12", fixed="8.2.20"),
    "php_2024": Vuln("PHP < 8.2.24 Multiple Vulnerabilities", 7.5,
                     ("CVE-2024-8925", "CVE-2024-8927", "CVE-2024-9026"), port="443",
                     installed="8.2.20", fixed="8.2.24"),
    "php_iconv": Vuln("glibc iconv() ISO-2022-CN-EXT Buffer Overflow (CVE-2024-2961) - PHP", 8.8,
                      ("CVE-2024-2961",), port="443"),
    "nginx_2021": Vuln("nginx 0.6.18 - 1.20.0 1-byte Memory Overwrite Vulnerability", 7.7,
                       ("CVE-2021-23017",), port="443", installed="1.18.0", fixed="1.20.1"),
    "nginx_mp4": Vuln("nginx < 1.27.1 ngx_http_mp4_module DoS Vulnerability", 4.7,
                      ("CVE-2024-7347",), port="443", installed="1.24.0", fixed="1.27.1"),
    "http2_reset": Vuln("HTTP/2 Rapid Reset DoS Vulnerability", 7.5, ("CVE-2023-44487",),
                        port="443"),
    # --- OpenSSH / OpenSSL ------------------------------------------------------
    "regresshion": Vuln("OpenSSH 8.5p1 - 9.7p1 Signal Handler Race Condition RCE (regreSSHion)",
                        8.1, ("CVE-2024-6387",), port="22", installed="8.9p1", fixed="9.8p1"),
    "openssh_2025": Vuln("OpenSSH < 9.9p2 Multiple Vulnerabilities", 6.8,
                         ("CVE-2025-26465", "CVE-2025-26466"), port="22",
                         installed="9.6p1", fixed="9.9p2"),
    "openssh_agent": Vuln("OpenSSH < 9.3p2 ssh-agent RCE Vulnerability", 9.8, ("CVE-2023-38408",),
                          port="22", installed="8.4p1", fixed="9.3p2"),
    "openssh_enum": Vuln("OpenSSH <= 7.7 User Enumeration Vulnerability", 5.3, ("CVE-2018-15473",),
                         port="22", installed="7.4", fixed="7.8"),
    "openssh_infoleak": Vuln("OpenSSH Information Disclosure Vulnerability (CVE-2020-14145)", 5.9,
                             ("CVE-2020-14145",), port="22", installed="8.2p1"),
    "openssh_privesc": Vuln("OpenSSH 6.2 - 8.7 Privilege Escalation Vulnerability", 7.0,
                            ("CVE-2021-41617",), port="22", installed="8.2p1", fixed="8.8"),
    "openssl_loop": Vuln("OpenSSL Infinite Loop DoS Vulnerability (CVE-2022-0778)", 7.5,
                         ("CVE-2022-0778",), port="443", installed="1.1.1l", fixed="1.1.1n"),
    "openssl_2023": Vuln("OpenSSL Multiple Vulnerabilities (20230207)", 7.5,
                         ("CVE-2023-0286", "CVE-2023-0215", "CVE-2022-4304", "CVE-2022-4450"),
                         port="443", installed="1.1.1s", fixed="1.1.1t"),
    "openssl_dos": Vuln("OpenSSL Multiple DoS Vulnerabilities (2024)", 5.3,
                        ("CVE-2024-0727", "CVE-2024-4741", "CVE-2024-13176", "CVE-2023-5678"),
                        installed="3.0.11", fixed="3.0.16"),
    "heartbleed": Vuln("OpenSSL Heartbeat Information Disclosure (Heartbleed)", 7.5,
                       ("CVE-2014-0160",), port="443", installed="1.0.1e", fixed="1.0.1g"),
    # --- Java / applications ------------------------------------------------------
    "log4shell": Vuln("Apache Log4j 2.x RCE Vulnerability (Log4Shell)", 10.0,
                      ("CVE-2021-44228", "CVE-2021-45046"), port="8080",
                      installed="2.14.1", fixed="2.17.1"),
    "spring4shell": Vuln("Spring Framework RCE Vulnerability (Spring4Shell)", 9.8,
                         ("CVE-2022-22965",), port="8080", installed="5.3.17", fixed="5.3.18"),
    "text4shell": Vuln("Apache Commons Text RCE Vulnerability (Text4Shell)", 9.8,
                       ("CVE-2022-42889",), port="8080", installed="1.9", fixed="1.10.0"),
    "ghostcat": Vuln("Apache Tomcat AJP RCE Vulnerability (Ghostcat)", 9.8, ("CVE-2020-1938",),
                     port="8009", installed="9.0.30", fixed="9.0.31"),
    "tomcat_multi": Vuln("Apache Tomcat Multiple Vulnerabilities (2023-2024)", 7.5,
                         ("CVE-2023-46589", "CVE-2023-28708", "CVE-2024-24549", "CVE-2024-52316"),
                         port="8080", installed="9.0.71", fixed="9.0.96"),
    "confluence_2023": Vuln("Atlassian Confluence Multiple Critical Vulnerabilities (2023)", 10.0,
                            ("CVE-2023-22515", "CVE-2023-22527"), port="8090",
                            installed="8.4.1", fixed="8.5.4"),
    "confluence_ognl": Vuln("Atlassian Confluence OGNL Injection RCE Vulnerability", 9.8,
                            ("CVE-2022-26134",), port="8090", installed="7.13.6"),
    "jenkins": Vuln("Jenkins < 2.442, LTS < 2.426.3 Arbitrary File Read Vulnerability", 9.8,
                    ("CVE-2024-23897",), port="8080", installed="2.426.2", fixed="2.426.3"),
    "activemq": Vuln("Apache ActiveMQ OpenWire RCE Vulnerability", 10.0, ("CVE-2023-46604",),
                     port="61616", installed="5.17.5", fixed="5.17.6"),
    "moveit": Vuln("Progress MOVEit Transfer SQL Injection Vulnerability", 9.8,
                   ("CVE-2023-34362",), port="443", installed="2023.0.0"),
    # --- Équipements ----------------------------------------------------------------
    "fortios_traversal": Vuln("Fortinet FortiOS SSL VPN Path Traversal Vulnerability", 9.8,
                              ("CVE-2018-13379",), port="10443", installed="6.0.4"),
    "fortios_heap": Vuln("Fortinet FortiOS SSL-VPN Heap Overflow Vulnerability", 9.8,
                         ("CVE-2023-27997",), port="10443", installed="7.0.11", fixed="7.0.12"),
    "fortios_auth": Vuln("Fortinet FortiOS Authentication Bypass Vulnerability", 9.8,
                         ("CVE-2022-40684",), port="443", installed="7.0.6", fixed="7.0.7"),
    "citrix_bleed": Vuln("Citrix NetScaler ADC/Gateway Information Disclosure (Citrix Bleed)", 9.4,
                         ("CVE-2023-4966",), port="443", installed="13.1-48.47"),
    "citrix_2019": Vuln("Citrix ADC/Gateway Path Traversal Vulnerability", 9.8, ("CVE-2019-19781",),
                        port="443", installed="13.0.47.24"),
    "citrix_rce": Vuln("Citrix NetScaler ADC/Gateway Unauthenticated RCE", 9.8, ("CVE-2023-3519",),
                       port="443", installed="13.1-48.47", fixed="13.1-49.13"),
    # --- Windows / Exchange / Samba ------------------------------------------------
    "win_kb": Vuln("Microsoft Windows Multiple Vulnerabilities (KB5062557)", 9.8, WIN_KB,
                   port="445", result="Vulnerable range:  10.0.17763.0 - 10.0.17763.7557\n"
                                      "File checked:      C:\\Windows\\system32\\Ntoskrnl.exe\n"
                                      "File version:      10.0.17763.7434\n"),
    "zerologon": Vuln("Microsoft Windows Netlogon Elevation of Privilege Vulnerability (Zerologon)",
                      10.0, ("CVE-2020-1472",), port="445"),
    "certifried": Vuln("Microsoft Active Directory Domain Services EoP (Certifried)", 8.8,
                       ("CVE-2022-26923",), port="445"),
    "printnightmare": Vuln("Microsoft Windows Print Spooler RCE Vulnerability (PrintNightmare)",
                           8.8, ("CVE-2021-34527", "CVE-2021-1675"), port="445"),
    "smbghost": Vuln("Microsoft Windows SMBv3 Compression RCE Vulnerability (SMBGhost)", 10.0,
                     ("CVE-2020-0796",), port="445"),
    "ms17_010": Vuln("Microsoft Windows SMB Server Multiple Vulnerabilities (MS17-010)", 8.1,
                     ("CVE-2017-0143", "CVE-2017-0144", "CVE-2017-0145", "CVE-2017-0146",
                      "CVE-2017-0147", "CVE-2017-0148"), port="445"),
    "bluekeep": Vuln("Microsoft Windows Remote Desktop Services RCE (BlueKeep)", 9.8,
                     ("CVE-2019-0708",), port="3389"),
    "ms08_067": Vuln("Microsoft Windows Server Service RCE Vulnerability (MS08-067)", 10.0,
                     ("CVE-2008-4250",), port="445"),
    "http_sys": Vuln("Microsoft IIS HTTP.sys RCE Vulnerability (MS15-034)", 10.0,
                     ("CVE-2015-1635",), port="80"),
    "tcpip_ipv6": Vuln("Microsoft Windows TCP/IP IPv6 RCE Vulnerability", 9.8, ("CVE-2024-38063",)),
    "proxylogon": Vuln("Microsoft Exchange Server Multiple RCE Vulnerabilities (ProxyLogon)", 9.8,
                       ("CVE-2021-26855", "CVE-2021-27065", "CVE-2021-26857", "CVE-2021-26858"),
                       port="443"),
    "proxynotshell": Vuln("Microsoft Exchange Server Multiple Vulnerabilities (ProxyNotShell)", 8.8,
                          ("CVE-2022-41040", "CVE-2022-41082"), port="443"),
    "samba_2017": Vuln("Samba Remote Code Execution Vulnerability (SambaCry)", 9.8,
                       ("CVE-2017-7494",), port="445", installed="4.5.9", fixed="4.6.4"),
    "samba_vfs": Vuln("Samba vfs_fruit Out-of-Bounds Heap RCE Vulnerability", 9.9,
                      ("CVE-2021-44142",), port="445", installed="4.13.5", fixed="4.13.17"),
    "samba_2023": Vuln("Samba Information Disclosure Vulnerability (CVE-2023-4091)", 6.5,
                       ("CVE-2023-4091",), port="445", installed="4.17.10", fixed="4.17.12"),
    # --- Linux (scan authentifié) ---------------------------------------------------
    "dirtypipe": Vuln("Linux Kernel Privilege Escalation Vulnerability (Dirty Pipe)", 7.8,
                      ("CVE-2022-0847",)),
    "baron_samedit": Vuln("sudo Heap-Based Buffer Overflow Vulnerability (Baron Samedit)", 7.8,
                          ("CVE-2021-3156",)),
    "pwnkit": Vuln("polkit pkexec Local Privilege Escalation Vulnerability (PwnKit)", 7.8,
                   ("CVE-2021-4034",)),
    "looney": Vuln("glibc ld.so Buffer Overflow Vulnerability (Looney Tunables)", 7.8,
                   ("CVE-2023-4911",)),
    "nftables": Vuln("Linux Kernel nf_tables Use-After-Free Vulnerability", 7.8, ("CVE-2024-1086",)),
    "sequoia": Vuln("Linux Kernel Filesystem Layer Privilege Escalation (Sequoia)", 7.8,
                    ("CVE-2021-33909",)),
    "curl_socks": Vuln("curl SOCKS5 Heap Buffer Overflow Vulnerabilities", 9.8,
                       ("CVE-2023-38545", "CVE-2023-38546")),
    "zlib": Vuln("zlib inflateGetHeader Heap Buffer Overflow Vulnerability", 9.8, ("CVE-2022-37434",)),
    "expat": Vuln("libexpat Multiple Vulnerabilities (2022)", 9.8, ("CVE-2022-25236",)),
}

# Lignes « Log » (informatives, CVSS 0.0) : exclues par défaut à l'import.
LOGS = {
    "log_os": Vuln("OS Detection Consolidation and Reporting", 0.0, sol_type=""),
    "log_services": Vuln("Services", 0.0, port="443", sol_type=""),
    "log_traceroute": Vuln("Traceroute", 0.0, sol_type=""),
    "log_cpe": Vuln("CPE Inventory", 0.0, sol_type=""),
}


@dataclass
class Host:
    ip: str
    name: str
    role: str
    criticality: int | None  # None = absent de l'inventaire
    vulns: list[str]
    only_scan1: set[str] = field(default_factory=set)  # corrigées au 2e scan
    only_scan2: set[str] = field(default_factory=set)  # apparues au 2e scan
    extra_ports: dict[str, list[str]] = field(default_factory=dict)  # doublons (autre port)
    in_scan1: bool = True
    in_scan2: bool = True


HOSTS = [
    Host("192.0.2.10", "ard-fw-01", "Pare-feu périmétrique", 3,
         ["fortios_traversal", "fortios_heap", "fortios_auth", "tls_deprecated", "sweet32",
          "cert_weak_sig", "tcp_ts"],
         only_scan1={"fortios_heap"}, extra_ports={"sweet32": ["8443"]}),
    Host("192.0.2.11", "ard-vpn-01", "Passerelle VPN", 3,
         ["citrix_bleed", "citrix_2019", "citrix_rce", "tls_deprecated", "dh_weak", "http_cleartext",
          "tcp_ts"],
         only_scan1={"citrix_2019"}),
    Host("192.0.2.20", "ard-web-01", "Site web public", 2,
         ["apache_traversal", "apache_traversal_active", "apache_multi_2021", "apache_ssrf",
          "apache_2023", "apache_2024a", "php_2024", "php_iconv", "jquery", "bootstrap",
          "tls_deprecated", "sweet32", "ssh_weak_enc", "ssh_terrapin", "openssh_2025",
          "regresshion", "openssl_2023", "http_cleartext", "cert_expired", "tcp_ts", "icmp_ts"],
         only_scan1={"apache_traversal", "apache_traversal_active", "apache_multi_2021",
                     "apache_ssrf"},
         only_scan2={"apache_2024b"}),
    Host("192.0.2.21", "ard-web-02", "Site web e-commerce (Windows)", 3,
         ["apache_2024a", "php_cgi", "jquery_old", "jqueryui", "tls_deprecated", "rdp_nla",
          "tcpip_ipv6", "tcp_ts"],
         only_scan2={"apache_2024b"}),
    Host("192.0.2.25", "ard-mail-01", "Messagerie Exchange", 3,
         ["proxylogon", "proxynotshell", "win_kb", "tls_deprecated", "sweet32", "rdp_nla", "tcp_ts"],
         only_scan1={"proxylogon"}, only_scan2={"cert_expired"}),
    Host("192.0.2.30", "ard-ftp-01", "Transfert de fichiers partenaires", 2,
         ["moveit", "anon_ftp", "ftp_cleartext", "tls_deprecated", "tcpip_ipv6", "tcp_ts"]),
    Host("192.0.2.40", "ard-proxy-01", "Reverse proxy", 2,
         ["nginx_2021", "nginx_mp4", "http2_reset", "openssl_loop", "ssh_weak_enc", "ssh_weak_mac",
          "ssh_terrapin", "openssh_enum", "openssh_privesc", "tcp_ts"],
         only_scan1={"nginx_2021"}),
    Host("198.51.100.5", "ard-dc-01", "Contrôleur de domaine", 3,
         ["zerologon", "certifried", "win_kb", "smb_v1", "rdp_nla", "tcp_ts"],
         only_scan1={"win_kb", "zerologon"}),
    Host("198.51.100.6", "ard-dc-02", "Contrôleur de domaine", 3,
         ["zerologon", "printnightmare", "win_kb", "rdp_nla", "tcp_ts"],
         only_scan1={"win_kb"}),
    Host("198.51.100.10", "ard-erp-01", "ERP (Tomcat / Java)", 3,
         ["log4shell", "spring4shell", "text4shell", "ghostcat", "tomcat_multi", "default_creds_http",
          "ssh_weak_enc", "openssh_infoleak", "openssh_privesc", "http_cleartext", "tls_deprecated",
          "tcp_ts"],
         only_scan1={"log4shell", "spring4shell"}),
    Host("198.51.100.11", "ard-db-01", "Base de données", 3,
         ["dirtypipe", "baron_samedit", "pwnkit", "looney", "nftables", "sequoia", "curl_socks", "zlib",
          "expat", "openssl_dos", "ssh_terrapin", "openssh_2025", "tcp_ts"],
         only_scan1={"baron_samedit", "pwnkit"}, only_scan2={"regresshion"}),
    Host("198.51.100.20", "ard-files-01", "Serveur de fichiers", 2,
         ["samba_2017", "samba_vfs", "samba_2023", "smb_v1", "ssh_weak_mac", "tcp_ts"],
         only_scan1={"samba_2017"}),
    Host("198.51.100.21", "ard-print-01", "Serveur d'impression", 1,
         ["printnightmare", "win_kb", "tcpip_ipv6", "snmp_public", "default_creds_http",
          "http_cleartext", "tcp_ts"]),
    Host("198.51.100.30", "ard-wiki-01", "Wiki interne", 2,
         ["confluence_2023", "confluence_ognl", "jquery", "tls_deprecated", "openssh_enum", "tcp_ts"],
         only_scan1={"confluence_ognl"}),
    Host("198.51.100.31", "ard-ci-01", "Intégration continue", 2,
         ["jenkins", "http_cleartext", "ssh_terrapin", "regresshion", "openssh_2025", "tcp_ts"]),
    Host("198.51.100.40", "ard-mon-01", "Supervision", 1,
         ["activemq", "snmp_public", "http_cleartext", "ssh_weak_enc", "openssh_infoleak",
          "nginx_mp4", "cert_weak_sig", "tcp_ts"]),
    Host("198.51.100.50", "ard-rds-01", "Bureau à distance", 2,
         ["smbghost", "tcpip_ipv6", "win_kb", "rdp_nla", "tls_deprecated", "sweet32", "tcp_ts"],
         extra_ports={"tls_deprecated": ["3389"]}),
    Host("198.51.100.60", "ard-lab-01", "Laboratoire de tests", 1,
         ["vnc_noauth", "telnet", "default_creds_ssh", "regresshion", "heartbleed", "tcp_ts"],
         in_scan2=False),  # non rescanné : ni « corrigé » ni « persistant »
    Host("198.51.100.61", "ard-legacy-01", "Application historique (Windows 2008)", 1,
         ["os_eol", "ms17_010", "bluekeep", "ms08_067", "http_sys", "smb_v1", "rdp_nla",
          "tls_deprecated", "sweet32", "tcp_ts"]),
    Host("198.51.100.70", "ard-cam-01", "Enregistreur vidéosurveillance", 1,
         ["default_creds_http", "telnet", "snmp_public", "heartbleed", "http_cleartext", "icmp_ts"]),
    # Absent de l'inventaire (criticité 2 par défaut), apparu au 2e scan.
    Host("198.51.100.99", "", "", None,
         ["default_creds_ssh", "regresshion", "ssh_weak_enc", "tcp_ts"], in_scan1=False),
]


@dataclass
class Scan:
    file: str
    task_name: str
    start: datetime
    header: list[str]
    number: int


SCANS = [
    Scan("openvas_ardoise_2026-10-14.csv", "Ardoise - Scan mensuel octobre 2026",
         datetime(2026, 10, 14, 21, 0, 0, tzinfo=UTC), HEADER_V1, 1),
    Scan("openvas_ardoise_2026-11-18.csv", "Ardoise - Scan mensuel novembre 2026",
         datetime(2026, 11, 18, 21, 0, 0, tzinfo=timezone(timedelta(hours=1))), HEADER_V2, 2),
]


def _uuid() -> str:
    return str(uuid.UUID(int=RNG.getrandbits(128), version=4))


def _oid(key: str) -> str:
    index = sorted(list(V) + list(LOGS)).index(key)
    return f"1.3.6.1.4.1.25623.1.0.99{index + 1:04d}"  # plage fictive


def _timestamp(dt: datetime) -> str:
    if dt.utcoffset() == timedelta(0):
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return dt.isoformat(timespec="seconds")


def _specific_result(v: Vuln, port: str, proto: str) -> str:
    if v.result:
        return v.result
    if v.installed:
        where = f"{port}/{proto}" if port else "general/tcp"
        fixed = v.fixed or "None"
        return (f"Installed version: {v.installed}\nFixed version:     {fixed}\n"
                f"Installation\npath / port:       {where}\n")
    if v.cves:
        return f"The host is vulnerable according to: {', '.join(v.cves[:3])}.\n"
    return ""


def _row(scan: Scan, task_id: str, host: Host, key: str, v: Vuln, port: str, ts: datetime) -> dict:
    proto = v.proto if port else ""
    row = {
        "IP": host.ip,
        "Hostname": f"{host.name}.ardoise.example" if host.name else "",
        "Port": port,
        "Port Protocol": proto,
        "CVSS": f"{v.cvss:.1f}",
        "Severity": v.severity,
        "QoD": RNG.choice(["70", "75", "80", "97", "98"]),
        "Solution Type": v.sol_type,
        "NVT Name": v.name,
        "Summary": f"{v.name}.\n  (Exemple fictif généré pour Priora.)",
        "Specific Result": _specific_result(v, port, proto),
        "NVT OID": _oid(key),
        "CVEs": ",".join(v.cves),
        "Task ID": task_id,
        "Task Name": scan.task_name,
        "Timestamp": _timestamp(ts),
        "Result ID": _uuid(),
        "Impact": "" if v.severity == "Log" else "Successful exploitation may compromise the host.",
        "Solution": v.solution if v.severity != "Log" else "",
        "Affected Software/OS": "",
        "Vulnerability Insight": "",
        "Vulnerability Detection Method": f"Details:\n{v.name}\n(OID: {_oid(key)})\n",
        "Product Detection Result": "",
        "BIDs": "",
        "CERTs": "CB-K00/0000,DFN-CERT-0000-0000" if v.cves else "",
        "Other References": "",
        # Valeurs fantaisistes : ces colonnes doivent être IGNORÉES par Priora.
        "Max Severity EPSS score": "0.5" if v.cves else "",
        "Max Severity EPSS percentile": "0.9" if v.cves else "",
    }
    return {k: row[k] for k in scan.header}


def generate() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    totals = {}
    for scan in SCANS:
        task_id = _uuid()
        rows = []
        ts = scan.start
        for host in HOSTS:
            if (scan.number == 1 and not host.in_scan1) or (scan.number == 2 and not host.in_scan2):
                continue
            keys = [k for k in host.vulns
                    if not (scan.number == 2 and k in host.only_scan1)]
            if scan.number == 2:
                keys += sorted(host.only_scan2)
            else:
                keys = [k for k in keys if k not in host.only_scan2]
            entries = [(k, V[k], V[k].port) for k in keys]
            for k, ports in host.extra_ports.items():
                if k in keys:
                    entries += [(k, V[k], p) for p in ports]
            # quelques lignes « Log » par hôte
            entries += [(k, LOGS[k], LOGS[k].port) for k in RNG.sample(sorted(LOGS), 2)]
            for key, vuln, port in entries:
                ts += timedelta(seconds=RNG.randint(5, 90))
                rows.append(_row(scan, task_id, host, key, vuln, port, ts))
        path = OUT / scan.file
        with path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=scan.header, quoting=csv.QUOTE_MINIMAL)
            writer.writeheader()
            writer.writerows(rows)
        totals[scan.file] = len(rows)

    with (OUT / "inventaire_ardoise.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["host", "role", "criticality"])
        for host in HOSTS:
            if host.criticality is not None:
                writer.writerow([host.ip, host.role, host.criticality])

    totals[OTHER_FILE] = generate_other_scanner()
    for name, count in totals.items():
        print(f"{name}: {count} lignes")


# --- Second scanner FICTIF (« Sonde »), importé via l'adaptateur « CSV mappé » -------
# Séparateur « ; », BOM UTF-8, sévérités en français, dates JJ/MM/AAAA : un format
# volontairement différent d'OpenVAS. Plusieurs couples (hôte, CVE) recoupent le
# scan OpenVAS de novembre pour illustrer la fusion multi-scanners.
OTHER_FILE = "autre_scanner_ardoise_2026-11-20.csv"
OTHER_HEADER = ["Asset", "DNS Name", "Port", "Proto", "Plugin ID", "Vulnerability", "CVE",
                "CVSS v3", "Risk", "Last Seen", "Remediation"]
OTHER_ROWS = [
    ("192.0.2.11", "ard-vpn-01", "443", "tcp", "SND-1001", "Citrix NetScaler Session Token Leak",
     "CVE-2023-4966", "9.4", "Critique", "Apply vendor build 13.1-49.15 and kill all sessions."),
    ("192.0.2.10", "ard-fw-01", "443", "tcp", "SND-2040", "TLS 64-bit Block Cipher (SWEET32)",
     "CVE-2016-2183", "7.5", "Élevé", "Disable 3DES cipher suites."),
    ("198.51.100.6", "ard-dc-02", "445", "tcp", "SND-3300", "Netlogon Elevation of Privilege",
     "CVE-2020-1472", "10.0 (AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H)", "Critique",
     "Install the August 2020 security update; enforce secure RPC."),
    ("198.51.100.11", "ard-db-01", "22", "tcp", "SND-4410", "OpenSSH signal handler race",
     "CVE-2024-6387", "8,1", "Élevé", "Upgrade OpenSSH to 9.8p1 or later."),
    ("198.51.100.31", "ard-ci-01", "22", "tcp", "SND-4410", "OpenSSH signal handler race",
     "CVE-2024-6387", "8,1", "Élevé", "Upgrade OpenSSH to 9.8p1 or later."),
    ("198.51.100.31", "ard-ci-01", "8080", "tcp", "SND-5120", "Jenkins CLI arbitrary file read",
     "CVE-2024-23897", "9.8", "Critique", "Upgrade Jenkins; disable the CLI."),
    ("198.51.100.31", "ard-ci-01", "22", "tcp", "SND-4415", "OpenSSH 9.x multiple issues",
     "CVE-2025-26465 CVE-2025-26466", "6.8", "Moyen", "Upgrade OpenSSH to 9.9p2."),
    ("198.51.100.11", "ard-db-01", "", "", "SND-6001", "OpenSSL denial of service (2024)",
     "CVE-2024-0727;CVE-2024-4741", "5.5", "Moyen", "Update the openssl package."),
    ("192.0.2.20", "ard-web-01", "443", "tcp", "SND-7002", "Apache httpd 2.4.59 mod_rewrite issues",
     "CVE-2024-38475, CVE-2024-38476", "9.1", "Critique", "Upgrade Apache httpd to 2.4.62."),
    ("198.51.100.21", "ard-print-01", "", "", "SND-3410", "Windows TCP/IP IPv6 remote code execution",
     "CVE-2024-38063", "9.8", "Critique", "Install the August 2024 cumulative update."),
    ("192.0.2.30", "ard-ftp-01", "443", "tcp", "SND-8100", "MOVEit Transfer SQL injection",
     "CVE-2023-34362", "9.8", "Critique",
     "Apply the vendor patch.\nThen review logs; rotate credentials."),
    ("198.51.100.40", "ard-mon-01", "161", "udp", "SND-9001", "SNMP agent default community",
     "", "7.5", "Élevé", "Change the community string; restrict SNMP to the admin network."),
    ("198.51.100.50", "ard-rds-01", "445", "tcp", "SND-9010", "SMB signing not required",
     "", "5.3", "Moyen", "Require SMB signing by GPO."),
    ("198.51.100.70", "ard-cam-01", "23", "tcp", "SND-9020", "Telnet service enabled",
     "", "4.8", "Moyen", "Disable Telnet; use SSH."),
    ("198.51.100.120", "ard-print-02", "445", "tcp", "SND-3350", "Print Spooler remote code execution",
     "CVE-2021-1675", "8.8", "Élevé", "Install the July 2021 security update; disable the spooler."),
    ("198.51.100.120", "ard-print-02", "", "", "SND-0001", "Operating system identified",
     "", "", "Info", ""),
    ("192.0.2.10", "ard-fw-01", "443", "tcp", "SND-0002", "Open port", "", "", "Info", ""),
    ("198.51.100.6", "ard-dc-02", "389", "tcp", "SND-0002", "Open port", "", "", "Info", ""),
]


def generate_other_scanner() -> int:
    start = datetime(2026, 11, 20, 9, 30)
    with (OUT / OTHER_FILE).open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh, delimiter=";", quoting=csv.QUOTE_MINIMAL)
        writer.writerow(OTHER_HEADER)
        for i, row in enumerate(OTHER_ROWS):
            ip, name, port, proto, plugin, title, cves, cvss, risk, fix = row
            seen = (start + timedelta(minutes=3 * i)).strftime("%d/%m/%Y %H:%M")
            writer.writerow([ip, f"{name}.ardoise.example", port, proto, plugin, title, cves,
                             cvss, risk, seen, fix.replace("\\n", "\n")])
    return len(OTHER_ROWS)


if __name__ == "__main__":
    generate()
