#!/usr/bin/env python3
"""
Cybersecurity Toolkit GUI (Tkinter)
Features:
 - Port scan (nmap)
 - IP lookup (curl/ipinfo)
 - Whois lookup
 - Password strength check (local)
 - File integrity check (sha256sum)
 - Virus scan (clamscan) - optional
 - Packet capture (tcpdump) - requires root
 - File encryption/decryption (gpg)
 - Send report via SMTP (user config)
 - Live log watcher (tail-like)
 - Firewall control (ufw) - requires root
 - Backup & Restore Reports
 - Open uploaded PPTX file (path included)
"""

import os
import sys
import subprocess
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
from datetime import datetime
import hashlib
import shutil
import smtplib
from email.message import EmailMessage

# === CONFIG ===
REPORT_DIR = os.path.join(os.getcwd(), "Reports")
os.makedirs(REPORT_DIR, exist_ok=True)

# Path to user's uploaded PPTX (provided in conversation)
PPTX_PATH = "/mnt/data/Cybersecurity-Toolkit-Menu.pptx"

# === Helper utilities ===
def run_subprocess(cmd, capture=True):
    """Run a shell command and return (returncode, stdout+stderr)."""
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, shell=True, text=True)
        output = ""
        for line in proc.stdout:
            output += line
        proc.wait()
        return proc.returncode, output
    except Exception as e:
        return 1, f"Error running command: {e}\n"

def save_report(name, content):
    ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    filename = os.path.join(REPORT_DIR, f"{name}_{ts}.txt")
    with open(filename, "w", encoding="utf-8") as f:
        f.write(content)
    return filename

def open_file_default(path):
    """Open a file with the system default application."""
    if not os.path.exists(path):
        messagebox.showerror("Not found", f"File not found: {path}")
        return
    try:
        if sys.platform.startswith("darwin"):
            subprocess.Popen(["open", path])
        elif os.name == "nt":
            os.startfile(path)
        else:
            subprocess.Popen(["xdg-open", path])
    except Exception as e:
        messagebox.showerror("Open failed", str(e))

def calc_sha256(file_path):
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

# === GUI Worker wrappers ===
def thread_wrap(fn):
    """Decorator to run function in a thread and avoid blocking GUI."""
    def wrapper(*args, **kwargs):
        t = threading.Thread(target=fn, args=args, kwargs=kwargs, daemon=True)
        t.start()
    return wrapper

# === Main Application ===
class ToolkitApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Cybersecurity Toolkit GUI")
        self.geometry("950x700")
        self.configure(bg="#1e1e2f")
        self.style = ttk.Style(self)
        self.style.theme_use('clam')
        self.style.configure("TLabel", background="#1e1e2f", foreground="#e6eef8", font=("Segoe UI", 11))
        self.style.configure("TButton", font=("Segoe UI", 10))
        self.style.configure("TEntry", font=("Segoe UI", 10))
        self.create_widgets()

    def create_widgets(self):
        # Header
        header = ttk.Label(self, text="Cybersecurity Toolkit (GUI)", font=("Segoe UI", 18, "bold"))
        header.pack(pady=12)

        # Top frame for quick actions
        top_frame = ttk.Frame(self)
        top_frame.pack(fill="x", padx=12)

        btn_scan = ttk.Button(top_frame, text="Port Scan (nmap)", command=self.port_scan_dialog)
        btn_scan.grid(row=0, column=0, padx=6, pady=6)

        btn_ip = ttk.Button(top_frame, text="IP Lookup (ipinfo)", command=self.ip_lookup_dialog)
        btn_ip.grid(row=0, column=1, padx=6, pady=6)

        btn_whois = ttk.Button(top_frame, text="Whois Lookup", command=self.whois_dialog)
        btn_whois.grid(row=0, column=2, padx=6, pady=6)

        btn_ping = ttk.Button(top_frame, text="Ping Test", command=self.ping_dialog)
        btn_ping.grid(row=0, column=3, padx=6, pady=6)

        btn_openppt = ttk.Button(top_frame, text="Open Presentation", command=lambda: open_file_default(PPTX_PATH))
        btn_openppt.grid(row=0, column=4, padx=6, pady=6)

        # Middle frames: inputs & results
        mid_frame = ttk.Frame(self)
        mid_frame.pack(fill="both", expand=True, padx=12, pady=8)

        # Left: controls
        left = ttk.Frame(mid_frame)
        left.pack(side="left", fill="y", padx=6)

        # Password checker
        ttk.Label(left, text="Password Check:").pack(anchor="w", pady=(6,0))
        self.pw_entry = ttk.Entry(left, width=30, show="*")
        self.pw_entry.pack(pady=4)
        ttk.Button(left, text="Check Password Strength", command=self.check_password).pack(pady=4)

        # File integrity
        ttk.Label(left, text="File Integrity:").pack(anchor="w", pady=(12,0))
        ttk.Button(left, text="Choose File & Check SHA256", command=self.file_integrity_dialog).pack(pady=4)

        # Virus scan
        ttk.Label(left, text="Virus Scan (ClamAV):").pack(anchor="w", pady=(12,0))
        ttk.Button(left, text="Choose File/Folder & Scan", command=self.virus_scan_dialog).pack(pady=4)

        # Packet capture
        ttk.Label(left, text="Packet Capture (tcpdump):").pack(anchor="w", pady=(12,0))
        ttk.Button(left, text="Start Capture (requires root)", command=self.pcap_dialog).pack(pady=4)

        # Encryption
        ttk.Label(left, text="File Encryption (gpg):").pack(anchor="w", pady=(12,0))
        ttk.Button(left, text="Encrypt File", command=self.encrypt_dialog).pack(pady=4)
        ttk.Button(left, text="Decrypt File", command=self.decrypt_dialog).pack(pady=4)

        # Firewall
        ttk.Label(left, text="Firewall (ufw):").pack(anchor="w", pady=(12,0))
        ttk.Button(left, text="Enable UFW", command=self.ufw_enable).pack(pady=2)
        ttk.Button(left, text="Disable UFW", command=self.ufw_disable).pack(pady=2)
        ttk.Button(left, text="UFW Status", command=self.ufw_status).pack(pady=2)

        # Backup & restore
        ttk.Label(left, text="Backup & Restore Reports:").pack(anchor="w", pady=(12,0))
        ttk.Button(left, text="Backup Reports (zip)", command=self.backup_reports).pack(pady=4)
        ttk.Button(left, text="Restore Reports (zip)", command=self.restore_reports).pack(pady=4)

        # Email report
        ttk.Label(left, text="Send Report via Email:").pack(anchor="w", pady=(12,0))
        ttk.Button(left, text="Send Last Report (SMTP)", command=self.send_last_report_dialog).pack(pady=4)

        # Log watcher
        ttk.Label(left, text="Live Log Watcher:").pack(anchor="w", pady=(12,0))
        ttk.Button(left, text="Open Log Watcher", command=self.open_log_watcher).pack(pady=4)

        # Right: output console
        right = ttk.Frame(mid_frame)
        right.pack(side="right", fill="both", expand=True, padx=6)

        ttk.Label(right, text="Output Console:").pack(anchor="w")
        self.output_console = scrolledtext.ScrolledText(right, height=28, bg="#0f1724", fg="#dbeafe", font=("Courier New", 10))
        self.output_console.pack(fill="both", expand=True)
        self.append_output("Welcome to Cybersecurity Toolkit GUI\n")

        # Bottom: report list
        bottom = ttk.Frame(self)
        bottom.pack(fill="x", padx=12, pady=6)
        ttk.Label(bottom, text="Saved Reports:").pack(anchor="w")
        self.report_list = tk.Listbox(bottom, height=4)
        self.report_list.pack(fill="x", expand=True, pady=4)
        ttk.Button(bottom, text="Refresh Reports", command=self.refresh_reports).pack(side="left")
        ttk.Button(bottom, text="Open Selected Report", command=self.open_selected_report).pack(side="left", padx=6)
        ttk.Button(bottom, text="Delete Selected Report", command=self.delete_selected_report).pack(side="left", padx=6)
        self.refresh_reports()

    # === Utility UI methods ===
    def append_output(self, text):
        self.output_console.insert(tk.END, text + "\n")
        self.output_console.see(tk.END)

    def refresh_reports(self):
        self.report_list.delete(0, tk.END)
        files = sorted(os.listdir(REPORT_DIR))
        for f in files:
            self.report_list.insert(tk.END, f)

    def open_selected_report(self):
        sel = self.report_list.curselection()
        if not sel:
            messagebox.showinfo("Select", "Please select a report first.")
            return
        name = self.report_list.get(sel[0])
        path = os.path.join(REPORT_DIR, name)
        open_file_default(path)

    def delete_selected_report(self):
        sel = self.report_list.curselection()
        if not sel:
            messagebox.showinfo("Select", "Please select a report first.")
            return
        name = self.report_list.get(sel[0])
        path = os.path.join(REPORT_DIR, name)
        if messagebox.askyesno("Confirm", f"Delete {name}?"):
            os.remove(path)
            self.refresh_reports()
            self.append_output(f"Deleted report {name}")

    # === Dialogs and actions ===
    def port_scan_dialog(self):
        d = tk.Toplevel(self)
        d.title("Port Scan")
        ttk.Label(d, text="Target IP or domain:").pack(padx=8, pady=6)
        e = ttk.Entry(d, width=40)
        e.pack(padx=8, pady=6)
        ttk.Button(d, text="Start Scan", command=lambda: self.port_scan_start(e.get(), d)).pack(pady=8)

    @thread_wrap
    def port_scan_start(self, target, dialog=None):
        if not target:
            messagebox.showerror("Input", "Please enter a target")
            return
        self.append_output(f"[nmap] Scanning {target} ...")
        cmd = f"nmap -sV -T4 {target}"
        rc, out = run_subprocess(cmd)
        fname = save_report("portscan", out)
        self.append_output(out)
        self.append_output(f"Saved report: {fname}")
        self.refresh_reports()
        if dialog: dialog.destroy()

    def ip_lookup_dialog(self):
        d = tk.Toplevel(self)
        d.title("IP Lookup")
        ttk.Label(d, text="IP address:").pack(padx=8, pady=6)
        e = ttk.Entry(d, width=30)
        e.pack(padx=8, pady=6)
        ttk.Button(d, text="Lookup", command=lambda: self.ip_lookup_start(e.get(), d)).pack(pady=8)

    @thread_wrap
    def ip_lookup_start(self, ip, dialog=None):
        if not ip:
            messagebox.showerror("Input", "Please enter an IP")
            return
        self.append_output(f"[ipinfo] Looking up {ip} ...")
        cmd = f"curl -s ipinfo.io/{ip}"
        rc, out = run_subprocess(cmd)
        fname = save_report("iptracker", out)
        self.append_output(out)
        self.append_output(f"Saved report: {fname}")
        self.refresh_reports()
        if dialog: dialog.destroy()

    def whois_dialog(self):
        d = tk.Toplevel(self)
        d.title("Whois Lookup")
        ttk.Label(d, text="Domain:").pack(padx=8, pady=6)
        e = ttk.Entry(d, width=40)
        e.pack(padx=8, pady=6)
        ttk.Button(d, text="Lookup", command=lambda: self.whois_start(e.get(), d)).pack(pady=8)

    @thread_wrap
    def whois_start(self, domain, dialog=None):
        if not domain:
            messagebox.showerror("Input", "Please enter a domain")
            return
        self.append_output(f"[whois] Looking up {domain} ...")
        cmd = f"whois {domain}"
        rc, out = run_subprocess(cmd)
        fname = save_report("whois", out)
        self.append_output(out)
        self.append_output(f"Saved report: {fname}")
        self.refresh_reports()
        if dialog: dialog.destroy()

    def ping_dialog(self):
        d = tk.Toplevel(self)
        d.title("Ping Test")
        ttk.Label(d, text="Host (IP/domain):").pack(padx=8, pady=6)
        e = ttk.Entry(d, width=30)
        e.pack(padx=8, pady=6)
        ttk.Button(d, text="Start Ping", command=lambda: self.ping_start(e.get(), d)).pack(pady=8)

    @thread_wrap
    def ping_start(self, host, dialog=None):
        if not host:
            messagebox.showerror("Input", "Please enter a host to ping")
            return
        self.append_output(f"[ping] Pinging {host} ...")
        cmd = f"ping -c 4 {host}"
        rc, out = run_subprocess(cmd)
        fname = save_report("ping", out)
        self.append_output(out)
        self.append_output(f"Saved report: {fname}")
        self.refresh_reports()
        if dialog: dialog.destroy()

    def check_password(self):
        pw = self.pw_entry.get()
        if not pw:
            messagebox.showinfo("Password", "Enter a password to check")
            return
        score = 0
        if len(pw) >= 8: score += 1
        if any(c.isupper() for c in pw): score += 1
        if any(c.islower() for c in pw): score += 1
        if any(c.isdigit() for c in pw): score += 1
        if any(c in "@#$%&*!" for c in pw): score += 1
        strength = "Weak"
        if score <= 2:
            strength = "Weak"
        elif score == 3:
            strength = "Medium"
        else:
            strength = "Strong"
        self.append_output(f"[password] Strength: {strength} (score {score}/5)")

    def file_integrity_dialog(self):
        path = filedialog.askopenfilename(title="Select file to check")
        if not path:
            return
        self.append_output(f"[sha256] Calculating for {path} ...")
        hashval = calc_sha256(path)
        out = f"File: {path}\nSHA256: {hashval}\n"
        fname = save_report("filecheck", out)
        self.append_output(out)
        self.append_output(f"Saved report: {fname}")
        self.refresh_reports()

    def virus_scan_dialog(self):
        path = filedialog.askopenfilename(title="Select file to scan (or choose a file within folder)")
        if not path:
            return
        self.append_output(f"[clamav] Scanning {path} ...")
        @thread_wrap
        def _scan():
            cmd = f"clamscan -r --bell -i {shlex_quote(path)}" if shutil.which("clamscan") else None
            if not cmd:
                out = "clamscan not installed. Install clamav to use this feature.\n"
                self.append_output(out)
                return
            rc, out = run_subprocess(cmd)
            fname = save_report("clamscan", out)
            self.append_output(out)
            self.append_output(f"Saved report: {fname}")
            self.refresh_reports()
        _scan()

    def pcap_dialog(self):
        d = tk.Toplevel(self)
        d.title("Packet Capture")
        ttk.Label(d, text="Interface (e.g., eth0/wlan0):").pack(padx=8, pady=6)
        iface = ttk.Entry(d, width=20)
        iface.pack(padx=8, pady=6)
        ttk.Label(d, text="Duration (seconds):").pack(padx=8, pady=6)
        dur = ttk.Entry(d, width=10)
        dur.insert(0, "15")
        dur.pack(padx=8, pady=6)
        ttk.Button(d, text="Start Capture (requires sudo)", command=lambda: self.pcap_start(iface.get(), dur.get(), d)).pack(pady=8)

    @thread_wrap
    def pcap_start(self, interface, duration, dialog=None):
        if not interface:
            messagebox.showerror("Input", "Please enter an interface")
            return
        try:
            dur_int = int(duration)
        except Exception:
            messagebox.showerror("Input", "Duration must be an integer")
            return
        outname = os.path.join(REPORT_DIR, f"pcap_{interface}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap")
        self.append_output(f"[tcpdump] Capturing on {interface} for {dur_int}s -> {outname}")
        # Note: tcpdump usually needs sudo
        cmd = f"sudo timeout {dur_int} tcpdump -i {interface} -w {outname}"
        rc, out = run_subprocess(cmd)
        # tcpdump usually writes binary pcap; we save a small text note as report too
        text = f"pcap file: {outname}\nReturn: {rc}\n"
        fname = save_report("pcap", text)
        self.append_output(text)
        self.append_output(f"Saved report: {fname}")
        self.refresh_reports()
        if dialog: dialog.destroy()

    def encrypt_dialog(self):
        path = filedialog.askopenfilename(title="Select file to encrypt")
        if not path:
            return
        d = tk.simpledialog.askstring("Recipient", "Enter recipient GPG key or email (or leave empty for symmetric):")
        if d:
            cmd = f"gpg --encrypt --recipient {d} --output {shlex_quote(path + '.gpg')} {shlex_quote(path)}"
        else:
            # symmetric encrypt (prompt will ask passphrase)
            cmd = f"gpg --symmetric --cipher-algo AES256 --output {shlex_quote(path + '.gpg')} {shlex_quote(path)}"
        self.append_output(f"[gpg] Encrypting {path} ...")
        rc, out = run_subprocess(cmd)
        fname = save_report("gpg_encrypt", out + ("\nEncrypted file: " + path + ".gpg"))
        self.append_output(out)
        self.append_output(f"Saved report: {fname}")
        self.refresh_reports()

    def decrypt_dialog(self):
        path = filedialog.askopenfilename(title="Select .gpg file to decrypt", filetypes=[("GPG files","*.gpg"),("All files","*.*")])
        if not path:
            return
        outpath = os.path.splitext(path)[0] + ".decrypted"
        cmd = f"gpg --output {shlex_quote(outpath)} --decrypt {shlex_quote(path)}"
        self.append_output(f"[gpg] Decrypting {path} ...")
        rc, out = run_subprocess(cmd)
        fname = save_report("gpg_decrypt", out + ("\nDecrypted file: " + outpath))
        self.append_output(out)
        self.append_output(f"Saved report: {fname}")
        self.refresh_reports()

    def ufw_enable(self):
        self.append_output("[ufw] Enabling firewall (may require sudo)...")
        rc, out = run_subprocess("sudo ufw enable")
        self.append_output(out)
        self.refresh_reports()

    def ufw_disable(self):
        self.append_output("[ufw] Disabling firewall (may require sudo)...")
        rc, out = run_subprocess("sudo ufw disable")
        self.append_output(out)
        self.refresh_reports()

    def ufw_status(self):
        rc, out = run_subprocess("sudo ufw status verbose")
        self.append_output(out)

    def backup_reports(self):
        save_path = filedialog.asksaveasfilename(defaultextension=".zip", filetypes=[("Zip files","*.zip")], title="Save backup as")
        if not save_path:
            return
        shutil.make_archive(save_path.replace('.zip',''), 'zip', REPORT_DIR)
        self.append_output(f"[backup] Saved backup to {save_path}")
        self.refresh_reports()

    def restore_reports(self):
        path = filedialog.askopenfilename(title="Select a backup zip to restore", filetypes=[("Zip files","*.zip")])
        if not path:
            return
        shutil.unpack_archive(path, REPORT_DIR)
        self.append_output(f"[restore] Restored backup {path}")
        self.refresh_reports()

    def open_log_watcher(self):
        d = tk.Toplevel(self)
        d.title("Log Watcher")
        ttk.Label(d, text="Enter log file path:").pack(padx=8, pady=6)
        e = ttk.Entry(d, width=60)
        e.pack(padx=8, pady=6)
        t = scrolledtext.ScrolledText(d, height=20, width=100, bg="#0b1220", fg="#e6eef8", font=("Courier New",10))
        t.pack(padx=8, pady=6)
        def start_watch():
            path = e.get()
            if not path or not os.path.isfile(path):
                messagebox.showerror("Error", "File not found")
                return
            def watcher():
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    # seek to end
                    f.seek(0, os.SEEK_END)
                    while True:
                        line = f.readline()
                        if not line:
                            import time
                            time.sleep(0.5)
                            continue
                        t.insert(tk.END, line)
                        t.see(tk.END)
            threading.Thread(target=watcher, daemon=True).start()
        ttk.Button(d, text="Start Watching", command=start_watch).pack(pady=6)

    def send_last_report_dialog(self):
        # Basic SMTP send; user must configure SMTP settings
        files = sorted(os.listdir(REPORT_DIR))
        if not files:
            messagebox.showinfo("No reports", "No reports available to send")
            return
        last = files[-1]
        last_path = os.path.join(REPORT_DIR, last)
        d = tk.Toplevel(self)
        d.title("Send Report via SMTP")
        ttk.Label(d, text="Recipient email:").pack(padx=6, pady=4)
        rec = ttk.Entry(d, width=40); rec.pack(padx=6, pady=4)
        ttk.Label(d, text="SMTP server (host:port):").pack(padx=6, pady=4)
        server = ttk.Entry(d, width=40); server.pack(padx=6, pady=4)
        ttk.Label(d, text="Sender email:").pack(padx=6, pady=4)
        sender = ttk.Entry(d, width=40); sender.pack(padx=6, pady=4)
        ttk.Label(d, text="SMTP username (if required):").pack(padx=6, pady=4)
        user = ttk.Entry(d, width=40); user.pack(padx=6, pady=4)
        ttk.Label(d, text="SMTP password (if required):").pack(padx=6, pady=4)
        pwd = ttk.Entry(d, width=40, show="*"); pwd.pack(padx=6, pady=4)

        def send():
            r = rec.get().strip()
            srv = server.get().strip()
            snd = sender.get().strip()
            usr = user.get().strip()
            p = pwd.get().strip()
            if not r or not srv or not snd:
                messagebox.showerror("Input", "Please fill recipient, server and sender")
                return
            host, port = srv.split(":") if ":" in srv else (srv, 587)
            try:
                with open(last_path, "r", encoding="utf-8", errors="ignore") as f:
                    data = f.read()
                msg = EmailMessage()
                msg["From"] = snd
                msg["To"] = r
                msg["Subject"] = f"Report: {last}"
                msg.set_content(data)
                smtp = smtplib.SMTP(host, int(port), timeout=15)
                smtp.starttls()
                if usr and p:
                    smtp.login(usr, p)
                smtp.send_message(msg)
                smtp.quit()
                messagebox.showinfo("Sent", f"Sent {last} to {r}")
            except Exception as ex:
                messagebox.showerror("Failed", str(ex))

        ttk.Button(d, text="Send", command=send).pack(pady=8)

# === Utility for shlex quoting (small helper) ===
def shlex_quote(s):
    return "'" + s.replace("'", "'\"'\"'") + "'"

# Run application
if __name__ == "__main__":
    app = ToolkitApp()
    app.mainloop()
