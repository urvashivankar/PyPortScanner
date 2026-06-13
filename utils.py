"""
utils.py - Helper functions for the Python Port Scanner.

This module contains validation, hostname resolution, and service-name
lookup utilities used by the scanner and GUI.
"""

import ipaddress
import re
import socket
from datetime import datetime
from typing import Optional, Tuple

# ---------------------------------------------------------------------------
# Common ports and their well-known service names (used for learning/demo).
# In real environments, services can run on non-standard ports.
# ---------------------------------------------------------------------------
COMMON_PORTS = {
    20: "FTP Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
}


def validate_ip_address(ip: str) -> bool:
    """
    Validate whether a string is a valid IPv4 or IPv6 address.

    Uses Python's ipaddress module, which follows RFC rules for IP formats.

    Args:
        ip: The IP address string to validate (e.g. "192.168.1.1").

    Returns:
        True if the string is a valid IP address, False otherwise.
    """
    try:
        ipaddress.ip_address(ip.strip())
        return True
    except ValueError:
        return False


def validate_hostname(hostname: str) -> bool:
    """
    Validate a domain name using a simplified hostname pattern.

    Accepts labels like "example.com" or "sub.example.co.uk".
    This is a basic check suitable for a beginner project.

    Args:
        hostname: Domain name string to validate.

    Returns:
        True if the hostname format looks valid, False otherwise.
    """
    hostname = hostname.strip().lower()
    if not hostname or len(hostname) > 253:
        return False

    # Each label: letters/digits/hyphens, cannot start or end with hyphen.
    pattern = r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$"
    return bool(re.match(pattern, hostname))


def validate_host(host: str) -> Tuple[bool, str]:
    """
    Validate that the user input is either a valid IP or domain name.

    Args:
        host: IP address or domain name entered by the user.

    Returns:
        A tuple (is_valid, message). message is empty when valid.
    """
    host = host.strip()
    if not host:
        return False, "Please enter an IP address or domain name."

    if validate_ip_address(host) or validate_hostname(host):
        return True, ""

    return False, "Invalid IP address or domain name format."


def resolve_host(host: str, timeout: float = 3.0) -> Tuple[Optional[str], str]:
    """
    Resolve a hostname to an IP address using DNS (socket.gethostbyname).

    If the input is already an IP address, it is returned unchanged.
    DNS resolution is the first step before opening TCP connections.

    Args:
        host: IP address or domain name.
        timeout: Seconds to wait for DNS lookup.

    Returns:
        (resolved_ip, error_message). resolved_ip is None on failure.
    """
    host = host.strip()

    if validate_ip_address(host):
        return host, ""

    try:
        socket.setdefaulttimeout(timeout)
        resolved = socket.gethostbyname(host)
        return resolved, ""
    except socket.gaierror:
        return None, f"Could not resolve hostname: {host}"
    except socket.timeout:
        return None, "DNS lookup timed out."
    except OSError as exc:
        return None, f"Network error during DNS lookup: {exc}"


def get_service_name(port: int) -> str:
    """
    Return the human-readable service name for a port number.

    Checks our COMMON_PORTS table first, then falls back to
    socket.getservbyport when available.

    Args:
        port: TCP port number (1-65535).

    Returns:
        Service name string, or "Unknown" if not recognized.
    """
    if port in COMMON_PORTS:
        return COMMON_PORTS[port]

    try:
        return socket.getservbyport(port, "tcp").upper()
    except OSError:
        return "Unknown"


def parse_port_range(port_input: str) -> Tuple[Optional[list], str]:
    """
    Parse user port input into a list of port numbers.

    Supported formats:
      - Single port:     "80"
      - Range:           "1-1024"
      - Comma-separated: "22,80,443"
      - Mixed:           "22,80-90,443"

    Args:
        port_input: Raw string from the user.

    Returns:
        (port_list, error_message). port_list is None on parse error.
    """
    port_input = port_input.strip()
    if not port_input:
        return None, "Please enter a port or port range."

    ports = set()
    parts = [part.strip() for part in port_input.split(",") if part.strip()]

    for part in parts:
        if "-" in part:
            bounds = part.split("-", 1)
            if len(bounds) != 2:
                return None, f"Invalid range format: {part}"

            try:
                start = int(bounds[0].strip())
                end = int(bounds[1].strip())
            except ValueError:
                return None, f"Port range must contain numbers: {part}"

            if start > end:
                start, end = end, start

            if start < 1 or end > 65535:
                return None, "Ports must be between 1 and 65535."

            ports.update(range(start, end + 1))
        else:
            try:
                port = int(part)
            except ValueError:
                return None, f"Invalid port number: {part}"

            if port < 1 or port > 65535:
                return None, f"Port {port} is out of range (1-65535)."

            ports.add(port)

    return sorted(ports), ""


def format_timestamp(when: Optional[datetime] = None) -> str:
    """
    Format a datetime for display in scan reports.

    Args:
        when: Datetime to format; uses current time if None.

    Returns:
        Human-readable timestamp string.
    """
    moment = when or datetime.now()
    return moment.strftime("%Y-%m-%d %H:%M:%S")
