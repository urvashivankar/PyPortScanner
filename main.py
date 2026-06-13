"""
main.py - GUI entry point for the Python Port Scanner.

Run this file to launch the Tkinter interface:
    python main.py
"""

import csv
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import List, Optional

from scanner import PortResult, PortScanner, ScanReport, get_default_ports
from utils import format_timestamp, parse_port_range, validate_host


# ---------------------------------------------------------------------------
# Color palette — clean, professional, beginner-friendly
# ---------------------------------------------------------------------------
COLORS = {
    "bg": "#f0f4f8",
    "card": "#ffffff",
    "primary": "#2563eb",
    "primary_hover": "#1d4ed8",
    "success": "#16a34a",
    "danger": "#dc2626",
    "text": "#1e293b",
    "muted": "#64748b",
    "border": "#cbd5e1",
    "open_bg": "#dcfce7",
    "closed_bg": "#f1f5f9",
    "header": "#0f172a",
}


class PortScannerApp:
    """Tkinter GUI for the Python Port Scanner."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Python Port Scanner")
        self.root.geometry("820x640")
        self.root.minsize(720, 560)
        self.root.configure(bg=COLORS["bg"])

        self.scanner = PortScanner(timeout=1.0, max_workers=50)
        self.scan_thread: Optional[threading.Thread] = None
        self.is_scanning = False
        self.current_report: Optional[ScanReport] = None

        self._build_ui()
        self._center_window()

    def _center_window(self) -> None:
        """Center the application window on the screen."""
        self.root.update_idletasks()
        width = self.root.winfo_width()
        height = self.root.winfo_height()
        x = (self.root.winfo_screenwidth() // 2) - (width // 2)
        y = (self.root.winfo_screenheight() // 2) - (height // 2)
        self.root.geometry(f"{width}x{height}+{x}+{y}")

    def _build_ui(self) -> None:
        """Construct all widgets and layout."""
        # Header
        header = tk.Frame(self.root, bg=COLORS["header"], height=72)
        header.pack(fill=tk.X)
        header.pack_propagate(False)

        tk.Label(
            header,
            text="Python Port Scanner",
            font=("Segoe UI", 18, "bold"),
            fg="#ffffff",
            bg=COLORS["header"],
        ).pack(side=tk.LEFT, padx=24, pady=16)

        tk.Label(
            header,
            text="TCP port enumeration for learning & authorized testing",
            font=("Segoe UI", 10),
            fg="#94a3b8",
            bg=COLORS["header"],
        ).pack(side=tk.LEFT, pady=20)

        # Main content card
        card = tk.Frame(self.root, bg=COLORS["card"], highlightbackground=COLORS["border"], highlightthickness=1)
        card.pack(fill=tk.X, padx=20, pady=(16, 8))

        # Target host
        tk.Label(card, text="Target Host (IP or Domain)", font=("Segoe UI", 10, "bold"), bg=COLORS["card"], fg=COLORS["text"]).grid(
            row=0, column=0, sticky="w", padx=16, pady=(16, 4)
        )
        self.host_var = tk.StringVar(value="127.0.0.1")
        self.host_entry = tk.Entry(
            card, textvariable=self.host_var, font=("Segoe UI", 11), relief=tk.FLAT,
            highlightbackground=COLORS["border"], highlightthickness=1,
        )
        self.host_entry.grid(row=1, column=0, sticky="ew", padx=16, pady=(0, 12))

        # Port mode selection
        tk.Label(card, text="Port Selection", font=("Segoe UI", 10, "bold"), bg=COLORS["card"], fg=COLORS["text"]).grid(
            row=2, column=0, sticky="w", padx=16, pady=(0, 4)
        )

        mode_frame = tk.Frame(card, bg=COLORS["card"])
        mode_frame.grid(row=3, column=0, sticky="ew", padx=16, pady=(0, 8))

        self.port_mode = tk.StringVar(value="common")
        tk.Radiobutton(
            mode_frame, text="Common Ports (FTP, SSH, HTTP, HTTPS, …)",
            variable=self.port_mode, value="common", bg=COLORS["card"], font=("Segoe UI", 10),
            activebackground=COLORS["card"], command=self._toggle_port_mode,
        ).pack(anchor="w")
        tk.Radiobutton(
            mode_frame, text="Custom Range (e.g. 1-1024 or 22,80,443)",
            variable=self.port_mode, value="custom", bg=COLORS["card"], font=("Segoe UI", 10),
            activebackground=COLORS["card"], command=self._toggle_port_mode,
        ).pack(anchor="w")

        self.custom_ports_var = tk.StringVar(value="1-1024")
        self.custom_ports_entry = tk.Entry(
            card, textvariable=self.custom_ports_var, font=("Segoe UI", 11), relief=tk.FLAT,
            highlightbackground=COLORS["border"], highlightthickness=1, state=tk.DISABLED,
        )
        self.custom_ports_entry.grid(row=4, column=0, sticky="ew", padx=16, pady=(0, 12))

        card.columnconfigure(0, weight=1)

        # Action buttons
        btn_frame = tk.Frame(self.root, bg=COLORS["bg"])
        btn_frame.pack(fill=tk.X, padx=20, pady=8)

        self.scan_btn = tk.Button(
            btn_frame, text="Start Scan", font=("Segoe UI", 11, "bold"),
            bg=COLORS["primary"], fg="#ffffff", activebackground=COLORS["primary_hover"],
            activeforeground="#ffffff", relief=tk.FLAT, padx=20, pady=8, cursor="hand2",
            command=self._start_scan,
        )
        self.scan_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.stop_btn = tk.Button(
            btn_frame, text="Stop", font=("Segoe UI", 11),
            bg=COLORS["danger"], fg="#ffffff", activebackground="#b91c1c",
            activeforeground="#ffffff", relief=tk.FLAT, padx=16, pady=8, cursor="hand2",
            command=self._stop_scan, state=tk.DISABLED,
        )
        self.stop_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.export_txt_btn = tk.Button(
            btn_frame, text="Export TXT", font=("Segoe UI", 10),
            bg=COLORS["card"], fg=COLORS["text"], relief=tk.FLAT, padx=14, pady=8,
            cursor="hand2", command=lambda: self._export_results("txt"), state=tk.DISABLED,
        )
        self.export_txt_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.export_csv_btn = tk.Button(
            btn_frame, text="Export CSV", font=("Segoe UI", 10),
            bg=COLORS["card"], fg=COLORS["text"], relief=tk.FLAT, padx=14, pady=8,
            cursor="hand2", command=lambda: self._export_results("csv"), state=tk.DISABLED,
        )
        self.export_csv_btn.pack(side=tk.LEFT)

        # Progress section
        progress_frame = tk.Frame(self.root, bg=COLORS["bg"])
        progress_frame.pack(fill=tk.X, padx=20, pady=(4, 8))

        self.progress_var = tk.DoubleVar(value=0)
        self.progress_bar = ttk.Progressbar(
            progress_frame, variable=self.progress_var, maximum=100, mode="determinate"
        )
        self.progress_bar.pack(fill=tk.X, pady=(0, 6))

        self.status_label = tk.Label(
            progress_frame, text="Ready to scan.", font=("Segoe UI", 10),
            bg=COLORS["bg"], fg=COLORS["muted"], anchor="w",
        )
        self.status_label.pack(fill=tk.X)

        self.time_label = tk.Label(
            progress_frame, text="", font=("Segoe UI", 9),
            bg=COLORS["bg"], fg=COLORS["muted"], anchor="w",
        )
        self.time_label.pack(fill=tk.X, pady=(2, 0))

        # Results table
        results_label = tk.Label(
            self.root, text="Scan Results", font=("Segoe UI", 11, "bold"),
            bg=COLORS["bg"], fg=COLORS["text"], anchor="w",
        )
        results_label.pack(fill=tk.X, padx=20, pady=(4, 4))

        table_frame = tk.Frame(self.root, bg=COLORS["bg"])
        table_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 12))

        columns = ("port", "status", "service")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=12)
        self.tree.heading("port", text="Port Number")
        self.tree.heading("status", text="Status")
        self.tree.heading("service", text="Service Name")
        self.tree.column("port", width=120, anchor="center")
        self.tree.column("status", width=120, anchor="center")
        self.tree.column("service", width=200, anchor="w")

        scrollbar = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        self.tree.tag_configure("open", background=COLORS["open_bg"])
        self.tree.tag_configure("closed", background=COLORS["closed_bg"])

        # Summary footer
        self.summary_label = tk.Label(
            self.root, text="Open ports: 0", font=("Segoe UI", 10, "bold"),
            bg=COLORS["bg"], fg=COLORS["success"], anchor="w",
        )
        self.summary_label.pack(fill=tk.X, padx=20, pady=(0, 16))

    def _toggle_port_mode(self) -> None:
        """Enable or disable the custom port input based on radio selection."""
        if self.port_mode.get() == "custom":
            self.custom_ports_entry.configure(state=tk.NORMAL)
        else:
            self.custom_ports_entry.configure(state=tk.DISABLED)

    def _get_ports_to_scan(self) -> tuple:
        """
        Determine which ports to scan based on UI settings.

        Returns:
            (ports_list, error_message)
        """
        if self.port_mode.get() == "common":
            return get_default_ports(), ""

        ports, error = parse_port_range(self.custom_ports_var.get())
        return ports or [], error

    def _start_scan(self) -> None:
        """Validate input and launch the scan in a background thread."""
        if self.is_scanning:
            return

        host = self.host_var.get().strip()
        is_valid, validation_error = validate_host(host)
        if not is_valid:
            messagebox.showerror("Invalid Input", validation_error)
            return

        ports, port_error = self._get_ports_to_scan()
        if port_error:
            messagebox.showerror("Invalid Ports", port_error)
            return

        if not ports:
            messagebox.showerror("No Ports", "No ports selected for scanning.")
            return

        # Reset UI for new scan
        self._clear_results()
        self.is_scanning = True
        self.scan_btn.configure(state=tk.DISABLED)
        self.stop_btn.configure(state=tk.NORMAL)
        self.export_txt_btn.configure(state=tk.DISABLED)
        self.export_csv_btn.configure(state=tk.DISABLED)
        self.progress_var.set(0)
        self.status_label.configure(text=f"Scanning {host} — 0/{len(ports)} ports…")
        self.time_label.configure(text="")
        self.summary_label.configure(text="Open ports: 0")

        self.scan_thread = threading.Thread(
            target=self._run_scan, args=(host, ports), daemon=True
        )
        self.scan_thread.start()

    def _run_scan(self, host: str, ports: List[int]) -> None:
        """Execute the scan (runs on a background thread)."""
        open_count = 0

        def on_progress(completed: int, total: int, result: PortResult) -> None:
            nonlocal open_count
            if result.status == "Open":
                open_count += 1
            percent = (completed / total) * 100
            self.root.after(0, lambda: self._update_progress(completed, total, percent, result, open_count))

        report = self.scanner.scan_ports(host, ports, on_progress=on_progress)
        self.root.after(0, lambda: self._scan_finished(report, open_count))

    def _update_progress(
        self, completed: int, total: int, percent: float, result: PortResult, open_count: int
    ) -> None:
        """Update progress bar and results table from the main thread."""
        self.progress_var.set(percent)
        self.status_label.configure(
            text=f"Scanning… {completed}/{total} ports checked"
        )
        self.summary_label.configure(text=f"Open ports: {open_count}")

        tag = "open" if result.status == "Open" else "closed"
        self.tree.insert("", tk.END, values=(result.port, result.status, result.service), tags=(tag,))

        # Auto-scroll to latest row
        children = self.tree.get_children()
        if children:
            self.tree.see(children[-1])

    def _scan_finished(self, report: ScanReport, open_count: int) -> None:
        """Handle scan completion and display summary."""
        self.is_scanning = False
        self.current_report = report
        self.scan_btn.configure(state=tk.NORMAL)
        self.stop_btn.configure(state=tk.DISABLED)

        if report.error:
            self.status_label.configure(text=f"Error: {report.error}")
            messagebox.showerror("Scan Error", report.error)
            return

        # Re-render results sorted by port number for a clean final view
        self._render_sorted_results(report.results)

        start_str = format_timestamp(report.start_time)
        end_str = format_timestamp(report.end_time)
        duration = (report.end_time - report.start_time).total_seconds()

        self.time_label.configure(
            text=f"Start: {start_str}  |  End: {end_str}  |  Duration: {duration:.2f}s"
        )
        self.progress_var.set(100)
        self.summary_label.configure(
            text=f"Open ports: {open_count}  |  Total scanned: {len(report.results)}"
        )

        if report.resolved_ip != report.target_host:
            resolved_note = f" (resolved to {report.resolved_ip})"
        else:
            resolved_note = ""

        self.status_label.configure(
            text=f"Scan complete{resolved_note}! Found {open_count} open port(s)."
        )

        if open_count > 0:
            self.export_txt_btn.configure(state=tk.NORMAL)
            self.export_csv_btn.configure(state=tk.NORMAL)

        messagebox.showinfo(
            "Scan Complete",
            f"Scan finished successfully.\n\n"
            f"Target: {report.target_host}\n"
            f"Open ports: {open_count}\n"
            f"Duration: {duration:.2f} seconds",
        )

    def _stop_scan(self) -> None:
        """Request the scanner to stop and update UI."""
        if self.is_scanning:
            self.scanner.stop()
            self.status_label.configure(text="Stopping scan…")
            self.stop_btn.configure(state=tk.DISABLED)

    def _clear_results(self) -> None:
        """Remove all rows from the results table."""
        for item in self.tree.get_children():
            self.tree.delete(item)

    def _render_sorted_results(self, results: List[PortResult]) -> None:
        """Rebuild the results table sorted by port number."""
        self._clear_results()
        for result in sorted(results, key=lambda r: r.port):
            tag = "open" if result.status == "Open" else "closed"
            self.tree.insert("", tk.END, values=(result.port, result.status, result.service), tags=(tag,))

    def _export_results(self, fmt: str) -> None:
        """Export scan results to TXT or CSV file."""
        if not self.current_report or not self.current_report.results:
            messagebox.showwarning("No Data", "No scan results to export.")
            return

        extension = ".txt" if fmt == "txt" else ".csv"
        filetypes = [("Text files", "*.txt")] if fmt == "txt" else [("CSV files", "*.csv")]

        filepath = filedialog.asksaveasfilename(
            defaultextension=extension,
            filetypes=filetypes,
            title=f"Export scan results as {fmt.upper()}",
        )
        if not filepath:
            return

        try:
            if fmt == "txt":
                self._write_txt(filepath, self.current_report)
            else:
                self._write_csv(filepath, self.current_report)
            messagebox.showinfo("Export Successful", f"Results saved to:\n{filepath}")
        except OSError as exc:
            messagebox.showerror("Export Failed", f"Could not save file:\n{exc}")

    def _write_txt(self, filepath: str, report: ScanReport) -> None:
        """Write a human-readable text report."""
        with open(filepath, "w", encoding="utf-8") as file:
            file.write("Python Port Scanner — Scan Report\n")
            file.write("=" * 40 + "\n\n")
            file.write(f"Target Host : {report.target_host}\n")
            file.write(f"Resolved IP : {report.resolved_ip}\n")
            file.write(f"Start Time  : {format_timestamp(report.start_time)}\n")
            file.write(f"End Time    : {format_timestamp(report.end_time)}\n")
            file.write(f"Open Ports  : {report.open_count}\n\n")
            file.write(f"{'Port':<8} {'Status':<10} {'Service'}\n")
            file.write("-" * 40 + "\n")

            for result in sorted(report.results, key=lambda r: r.port):
                file.write(f"{result.port:<8} {result.status:<10} {result.service}\n")

    def _write_csv(self, filepath: str, report: ScanReport) -> None:
        """Write results as a CSV spreadsheet."""
        with open(filepath, "w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(["Target Host", report.target_host])
            writer.writerow(["Resolved IP", report.resolved_ip])
            writer.writerow(["Start Time", format_timestamp(report.start_time)])
            writer.writerow(["End Time", format_timestamp(report.end_time)])
            writer.writerow(["Open Port Count", report.open_count])
            writer.writerow([])
            writer.writerow(["Port", "Status", "Service"])

            for result in sorted(report.results, key=lambda r: r.port):
                writer.writerow([result.port, result.status, result.service])


def main() -> None:
    """Application entry point."""
    root = tk.Tk()
    PortScannerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
