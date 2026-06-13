"""
scanner.py - Core port scanning logic for the Python Port Scanner.

Port scanning works by attempting a TCP connection (socket.connect_ex)
to each target port. If the connection succeeds, the port is considered
"open" — meaning a service is listening and accepting connections.
"""

import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, List, Optional

from utils import COMMON_PORTS, get_service_name, resolve_host


@dataclass
class PortResult:
    """Stores the outcome of scanning a single port."""

    port: int
    status: str  # "Open" or "Closed"
    service: str


@dataclass
class ScanReport:
    """Complete results and metadata from a port scan."""

    target_host: str
    resolved_ip: str
    results: List[PortResult] = field(default_factory=list)
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    error: str = ""

    @property
    def open_ports(self) -> List[PortResult]:
        """Return only ports that responded as open."""
        return [r for r in self.results if r.status == "Open"]

    @property
    def open_count(self) -> int:
        """Total number of open ports found."""
        return len(self.open_ports)

    @property
    def is_complete(self) -> bool:
        """True when the scan finished without a fatal error."""
        return not self.error and self.end_time is not None


class PortScanner:
    """
    Multi-threaded TCP port scanner.

    Each worker thread tries to connect to one port on the target host.
    Threading speeds up scans because most time is spent waiting on
    network timeouts for closed ports.
    """

    DEFAULT_TIMEOUT = 1.0
    DEFAULT_THREADS = 50

    def __init__(self, timeout: float = DEFAULT_TIMEOUT, max_workers: int = DEFAULT_THREADS):
        """
        Initialize the scanner.

        Args:
            timeout: Seconds to wait per port before marking it closed.
            max_workers: Maximum concurrent scanning threads.
        """
        self.timeout = timeout
        self.max_workers = max_workers
        self._stop_event = threading.Event()

    def stop(self) -> None:
        """Signal all running scan workers to stop as soon as possible."""
        self._stop_event.set()

    def reset(self) -> None:
        """Clear the stop flag before starting a new scan."""
        self._stop_event.clear()

    def scan_port(self, host: str, port: int) -> PortResult:
        """
        Scan a single TCP port on the target host.

        Uses connect_ex(), which returns 0 on success (port open)
        or a non-zero error code (port closed/filtered).

        Args:
            host: Resolved IP address of the target.
            port: Port number to probe.

        Returns:
            PortResult with status and service name.
        """
        service = get_service_name(port)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)

        try:
            result_code = sock.connect_ex((host, port))
            status = "Open" if result_code == 0 else "Closed"
        except socket.timeout:
            status = "Closed"
        except OSError:
            # Host unreachable, connection refused, etc.
            status = "Closed"
        finally:
            sock.close()

        return PortResult(port=port, status=status, service=service)

    def scan_ports(
        self,
        target: str,
        ports: List[int],
        on_progress: Optional[Callable[[int, int, PortResult], None]] = None,
        on_port_found: Optional[Callable[[PortResult], None]] = None,
    ) -> ScanReport:
        """
        Scan multiple ports using a thread pool.

        Workflow:
          1. Resolve hostname to IP (if needed).
          2. Submit one scan task per port to the thread pool.
          3. Collect results and invoke callbacks for UI updates.

        Args:
            target: IP address or domain name.
            ports: List of port numbers to scan.
            on_progress: Called as (completed, total, latest_result).
            on_port_found: Called immediately when an open port is found.

        Returns:
            ScanReport containing all results and timing info.
        """
        self.reset()
        report = ScanReport(target_host=target.strip(), resolved_ip="")
        report.start_time = datetime.now()

        resolved_ip, resolve_error = resolve_host(target)
        if resolve_error:
            report.error = resolve_error
            report.end_time = datetime.now()
            return report

        report.resolved_ip = resolved_ip
        total = len(ports)
        completed = 0
        results_lock = threading.Lock()
        ordered_results: List[Optional[PortResult]] = [None] * total
        port_to_index = {port: idx for idx, port in enumerate(ports)}

        def worker(port: int) -> PortResult:
            if self._stop_event.is_set():
                return PortResult(port=port, status="Closed", service=get_service_name(port))
            return self.scan_port(resolved_ip, port)

        try:
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                future_map = {executor.submit(worker, port): port for port in ports}

                for future in as_completed(future_map):
                    if self._stop_event.is_set():
                        break

                    port = future_map[future]
                    try:
                        result = future.result()
                    except Exception:
                        result = PortResult(
                            port=port, status="Closed", service=get_service_name(port)
                        )

                    with results_lock:
                        ordered_results[port_to_index[port]] = result
                        completed += 1

                    if on_progress:
                        on_progress(completed, total, result)

                    if result.status == "Open" and on_port_found:
                        on_port_found(result)

        except OSError as exc:
            report.error = f"Network error: {exc}"
        except Exception as exc:
            report.error = f"Unexpected error: {exc}"

        report.results = [r for r in ordered_results if r is not None]
        report.end_time = datetime.now()
        return report


def get_default_ports() -> List[int]:
    """Return the list of common ports defined in utils.COMMON_PORTS."""
    return sorted(COMMON_PORTS.keys())
