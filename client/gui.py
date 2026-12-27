"""Tkinter graphical user interface for SecureShare."""

from __future__ import annotations

import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Any, Callable

from common.config import ClientConfig
from common.utilities import format_bytes
from client.network_client import ClientRequestError, NetworkClient
from client.notification_handler import NotificationHandler
from client.transfer_manager import TransferManager


class _DialogForm(tk.Toplevel):
    """Reusable modal form dialog for multi-field inputs."""

    def __init__(self, parent: tk.Misc, title: str, fields: list[tuple[str, str, bool]]) -> None:
        super().__init__(parent)
        self.title(title)
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        self.result: dict[str, str] | None = None
        self._vars: dict[str, tk.StringVar] = {}

        frame = ttk.Frame(self, padding=14)
        frame.pack(fill=tk.BOTH, expand=True)

        for idx, (key, label, secret) in enumerate(fields):
            ttk.Label(frame, text=label).grid(row=idx, column=0, sticky=tk.W, pady=4, padx=(0, 8))
            var = tk.StringVar()
            entry = ttk.Entry(frame, textvariable=var, width=36, show="*" if secret else "")
            entry.grid(row=idx, column=1, sticky=tk.EW, pady=4)
            self._vars[key] = var
            if idx == 0:
                entry.focus_set()

        btn_row = ttk.Frame(frame)
        btn_row.grid(row=len(fields), column=0, columnspan=2, pady=(12, 0), sticky=tk.E)
        ttk.Button(btn_row, text="Cancel", command=self.destroy).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(btn_row, text="Confirm", command=self._on_ok).pack(side=tk.RIGHT)

        self.bind("<Return>", lambda _e: self._on_ok())
        self.bind("<Escape>", lambda _e: self.destroy())
        self.wait_window(self)

    def _on_ok(self) -> None:
        self.result = {k: v.get() for k, v in self._vars.items()}
        self.destroy()


class SecureShareGUI:
    """Thread-safe Tkinter dashboard and login interface for SecureShare."""

    def __init__(self, root: tk.Tk, config: ClientConfig, window_title: str | None = None) -> None:
        self.root = root
        self.config = config
        self.root.title(window_title or "SecureShare - Network File Sharing System")
        self.root.geometry("1040x660")
        self.root.minsize(880, 560)

        self.notification_handler = NotificationHandler()
        self.client = NetworkClient(config, notification_handler=self.notification_handler)
        self.client.on_disconnect = self._handle_unexpected_disconnect
        self.transfer_manager = TransferManager(self.client)

        self._ui_queue: queue.Queue[Callable[[], None]] = queue.Queue()
        self._current_folder = "/"
        self._listing_items: dict[str, dict[str, Any]] = {}
        self._search_items: dict[str, dict[str, Any]] = {}

        # Style setup
        style = ttk.Style()
        if "clam" in style.theme_names():
            style.theme_use("clam")

        self._build_login_screen()
        self._build_dashboard_screen()
        self._show_login_screen()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(60, self._poll_ui_events)

    # ------------------------------------------------------------------
    # Thread-safe UI event bridge
    # ------------------------------------------------------------------

    def _post_ui(self, fn: Callable[[], None]) -> None:
        self._ui_queue.put(fn)

    def _run_bg(self, fn: Callable[[], None]) -> None:
        threading.Thread(target=fn, daemon=True).start()

    def _poll_ui_events(self) -> None:
        while True:
            try:
                fn = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except Exception as exc:
                self._append_notification_line(f"[UI Error] {exc}")

        # Drain server-pushed notifications onto the notification panel
        notifications = self.notification_handler.drain()
        if notifications:
            should_refresh = False
            for note in notifications:
                line = self.notification_handler.format_notification(note)
                self._append_notification_line(line)
                if self.notification_handler.should_refresh_listing(note):
                    should_refresh = True
            if should_refresh and self.client.is_authenticated:
                self.refresh_listing()

        self.root.after(60, self._poll_ui_events)

    # ------------------------------------------------------------------
    # Screen construction: Login & Connection
    # ------------------------------------------------------------------

    def _build_login_screen(self) -> None:
        self.login_frame = ttk.Frame(self.root, padding=24)

        card = ttk.LabelFrame(self.login_frame, text="SecureShare TLS Client Connection & Authentication", padding=24)
        card.place(relx=0.5, rely=0.45, anchor=tk.CENTER)

        ttk.Label(card, text="SecureShare", font=("Segoe UI", 18, "bold")).grid(
            row=0, column=0, columnspan=2, pady=(0, 6)
        )
        ttk.Label(card, text="Encrypted TCP/TLS Network File Sharing").grid(
            row=1, column=0, columnspan=2, pady=(0, 16)
        )

        self.ip_var = tk.StringVar(value=self.config.server_ip)
        self.port_var = tk.StringVar(value=str(self.config.server_port))
        self.username_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.login_status_var = tk.StringVar(value="Status: Disconnected")

        fields = [
            ("Server IP Address:", self.ip_var, False),
            ("Server Port:", self.port_var, False),
            ("Username:", self.username_var, False),
            ("Password:", self.password_var, True),
        ]
        for idx, (label, var, secret) in enumerate(fields, start=2):
            ttk.Label(card, text=label).grid(row=idx, column=0, sticky=tk.W, pady=6, padx=(0, 12))
            ent = ttk.Entry(card, textvariable=var, width=32, show="*" if secret else "")
            ent.grid(row=idx, column=1, sticky=tk.EW, pady=6)
            if idx == 4:
                ent.focus_set()

        btn_frame = ttk.Frame(card)
        btn_frame.grid(row=6, column=0, columnspan=2, pady=(16, 8), sticky=tk.EW)
        self.connect_login_btn = ttk.Button(btn_frame, text="Connect & Login", command=self._on_connect_login)
        self.connect_login_btn.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=(0, 6))
        self.register_btn = ttk.Button(btn_frame, text="Register New User", command=self._on_register_dialog)
        self.register_btn.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=(0, 6))
        self.ping_btn = ttk.Button(btn_frame, text="Test Connection", command=self._on_test_connection)
        self.ping_btn.pack(side=tk.LEFT, expand=True, fill=tk.X)

        ttk.Label(card, textvariable=self.login_status_var, foreground="#1f4e79").grid(
            row=7, column=0, columnspan=2, pady=(8, 0), sticky=tk.W
        )

    # ------------------------------------------------------------------
    # Screen construction: Main Dashboard
    # ------------------------------------------------------------------

    def _build_dashboard_screen(self) -> None:
        self.dashboard_frame = ttk.Frame(self.root, padding=10)
        self.dashboard_frame.columnconfigure(0, weight=1)
        self.dashboard_frame.rowconfigure(2, weight=1)

        # Row 0: Header bar
        header = ttk.Frame(self.dashboard_frame)
        header.grid(row=0, column=0, sticky=tk.EW, pady=(0, 8))
        ttk.Label(header, text="SecureShare", font=("Segoe UI", 14, "bold")).pack(side=tk.LEFT)

        self.dash_user_var = tk.StringVar(value="User: -")
        self.dash_status_var = tk.StringVar(value="Disconnected")
        ttk.Label(header, textvariable=self.dash_user_var, padding=(18, 0)).pack(side=tk.LEFT)
        ttk.Label(header, textvariable=self.dash_status_var, foreground="#0b6e4f").pack(side=tk.LEFT)

        ttk.Button(header, text="Disconnect", command=self._on_disconnect).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(header, text="Logout", command=self._on_logout).pack(side=tk.RIGHT)

        # Row 1: Folder navigation + action toolbar
        nav_frame = ttk.Frame(self.dashboard_frame)
        nav_frame.grid(row=1, column=0, sticky=tk.EW, pady=(0, 6))
        ttk.Button(nav_frame, text="Home (/)", command=lambda: self.navigate_to("/")).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(nav_frame, text="Up", command=self._on_go_up).pack(side=tk.LEFT, padx=(0, 8))
        ttk.Label(nav_frame, text="Current Path:").pack(side=tk.LEFT)
        self.path_var = tk.StringVar(value="/")
        ttk.Entry(nav_frame, textvariable=self.path_var, state="readonly", width=48).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=6
        )
        ttk.Button(nav_frame, text="Refresh", command=self.refresh_listing).pack(side=tk.RIGHT)

        # Row 2: Main notebook (Browser + Search) and Action buttons
        mid_pane = ttk.Frame(self.dashboard_frame)
        mid_pane.grid(row=2, column=0, sticky=tk.NSEW)
        mid_pane.columnconfigure(0, weight=1)
        mid_pane.rowconfigure(0, weight=1)

        self.notebook = ttk.Notebook(mid_pane)
        self.notebook.grid(row=0, column=0, sticky=tk.NSEW)

        # Tab 1: File & folder browser
        browser_tab = ttk.Frame(self.notebook, padding=6)
        browser_tab.columnconfigure(0, weight=1)
        browser_tab.rowconfigure(0, weight=1)
        self.notebook.add(browser_tab, text="Files & Folders")

        cols = ("name", "type", "size", "created", "uploader", "protection")
        self.tree = ttk.Treeview(browser_tab, columns=cols, show="headings", selectmode="browse", height=10)
        headers = {
            "name": ("Name", 210),
            "type": ("Type", 75),
            "size": ("Size", 90),
            "created": ("Creation Time", 155),
            "uploader": ("Uploader", 105),
            "protection": ("Protection", 95),
        }
        for col, (text, width) in headers.items():
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor=tk.W)
        self.tree.grid(row=0, column=0, sticky=tk.NSEW)
        self.tree.bind("<Double-1>", self._on_tree_double_click)

        tree_scroll = ttk.Scrollbar(browser_tab, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=tree_scroll.set)
        tree_scroll.grid(row=0, column=1, sticky=tk.NS)

        # Right-side action sidebar
        actions_frame = ttk.LabelFrame(mid_pane, text="Actions", padding=8)
        actions_frame.grid(row=0, column=1, sticky=tk.NS, padx=(8, 0))

        action_buttons = [
            ("Upload File", self._on_upload),
            ("Download File", self._on_download_selected),
            ("Create File", self._on_create_file),
            ("Create Folder", self._on_create_folder),
            ("Create Nested Folders", self._on_create_nested_folders),
            ("Delete File", self._on_delete_file),
            ("Delete Folder", self._on_delete_folder),
            ("Set Password", self._on_set_password),
            ("Change Password", self._on_change_password),
            ("Remove Password", self._on_remove_password),
            ("View Metadata", self._on_view_metadata),
            ("Refresh", self.refresh_listing),
        ]
        for idx, (label, cmd) in enumerate(action_buttons):
            ttk.Button(actions_frame, text=label, command=cmd, width=20).grid(
                row=idx, column=0, sticky=tk.EW, pady=1
            )

        # Tab 2: Search tab
        search_tab = ttk.Frame(self.notebook, padding=8)
        search_tab.columnconfigure(0, weight=1)
        search_tab.rowconfigure(2, weight=1)
        self.notebook.add(search_tab, text="Search")

        filter_frame = ttk.LabelFrame(search_tab, text="Search Criteria", padding=8)
        filter_frame.grid(row=0, column=0, sticky=tk.EW, pady=(0, 8))

        self.s_filename = tk.StringVar()
        self.s_type = tk.StringVar()
        self.s_uploader = tk.StringVar()
        self.s_min_size = tk.StringVar()
        self.s_max_size = tk.StringVar()
        self.s_date_from = tk.StringVar()
        self.s_date_to = tk.StringVar()
        self.s_folder = tk.StringVar()

        search_inputs = [
            ("Filename:", self.s_filename, 0, 0),
            ("File Type/Ext:", self.s_type, 0, 2),
            ("Uploader:", self.s_uploader, 0, 4),
            ("Folder Scope:", self.s_folder, 0, 6),
            ("Min Size (B):", self.s_min_size, 1, 0),
            ("Max Size (B):", self.s_max_size, 1, 2),
            ("Date From (YYYY-MM-DD):", self.s_date_from, 1, 4),
            ("Date To (YYYY-MM-DD):", self.s_date_to, 1, 6),
        ]
        for label, var, r, c in search_inputs:
            ttk.Label(filter_frame, text=label).grid(row=r, column=c, sticky=tk.W, padx=(4, 3), pady=3)
            ttk.Entry(filter_frame, textvariable=var, width=13).grid(row=r, column=c + 1, sticky=tk.EW, padx=(0, 6), pady=3)
            filter_frame.columnconfigure(c + 1, weight=1)

        s_btn_row = ttk.Frame(search_tab)
        s_btn_row.grid(row=1, column=0, sticky=tk.EW, pady=(0, 6))
        ttk.Button(s_btn_row, text="Search", command=self._on_search).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(s_btn_row, text="Clear", command=self._on_clear_search).pack(side=tk.LEFT, padx=(0, 14))
        ttk.Button(s_btn_row, text="Download Selected", command=self._on_download_search_selected).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(s_btn_row, text="View Metadata", command=self._on_metadata_search_selected).pack(side=tk.LEFT)

        scols = ("name", "type", "size", "created", "uploader", "folder", "protection")
        self.search_tree = ttk.Treeview(search_tab, columns=scols, show="headings", selectmode="browse", height=8)
        sheaders = {
            "name": ("Filename", 150),
            "type": ("Type", 60),
            "size": ("Size", 80),
            "created": ("Creation Time", 145),
            "uploader": ("Uploader", 95),
            "folder": ("Folder Path", 150),
            "protection": ("Protected", 80),
        }
        for col, (text, width) in sheaders.items():
            self.search_tree.heading(col, text=text)
            self.search_tree.column(col, width=width, anchor=tk.W)
        self.search_tree.grid(row=2, column=0, sticky=tk.NSEW)
        s_scroll = ttk.Scrollbar(search_tab, orient=tk.VERTICAL, command=self.search_tree.yview)
        self.search_tree.configure(yscrollcommand=s_scroll.set)
        s_scroll.grid(row=2, column=1, sticky=tk.NS)

        # Row 3: Transfer progress + Real-time notifications
        bottom_pane = ttk.PanedWindow(self.dashboard_frame, orient=tk.HORIZONTAL)
        bottom_pane.grid(row=3, column=0, sticky=tk.EW, pady=(8, 0))

        # Transfer progress panel
        prog_frame = ttk.LabelFrame(bottom_pane, text="Transfer Progress", padding=8)
        bottom_pane.add(prog_frame, weight=1)

        self.tx_type_var = tk.StringVar(value="Type: Idle")
        self.tx_file_var = tk.StringVar(value="File: -")
        self.tx_bytes_var = tk.StringVar(value="0 / 0 B (0.0%)")
        self.tx_speed_var = tk.StringVar(value="Speed: 0 B/s")
        self.tx_status_var = tk.StringVar(value="Status: Ready")
        self.tx_progress_var = tk.DoubleVar(value=0.0)

        ttk.Label(prog_frame, textvariable=self.tx_type_var).grid(row=0, column=0, sticky=tk.W)
        ttk.Label(prog_frame, textvariable=self.tx_file_var).grid(row=0, column=1, sticky=tk.W, padx=(12, 0))
        self.progress_bar = ttk.Progressbar(prog_frame, variable=self.tx_progress_var, maximum=100.0, length=320)
        self.progress_bar.grid(row=1, column=0, columnspan=2, sticky=tk.EW, pady=6)
        ttk.Label(prog_frame, textvariable=self.tx_bytes_var).grid(row=2, column=0, sticky=tk.W)
        ttk.Label(prog_frame, textvariable=self.tx_speed_var).grid(row=2, column=1, sticky=tk.W, padx=(12, 0))
        ttk.Label(prog_frame, textvariable=self.tx_status_var).grid(row=3, column=0, columnspan=2, sticky=tk.W, pady=(4, 0))
        prog_frame.columnconfigure(1, weight=1)

        # Notification panel
        note_frame = ttk.LabelFrame(bottom_pane, text="Real-Time Notifications", padding=8)
        bottom_pane.add(note_frame, weight=2)
        note_frame.columnconfigure(0, weight=1)
        note_frame.rowconfigure(0, weight=1)

        self.note_text = tk.Text(note_frame, height=5, state=tk.DISABLED, wrap=tk.WORD, font=("Consolas", 9))
        self.note_text.grid(row=0, column=0, sticky=tk.NSEW)
        note_scroll = ttk.Scrollbar(note_frame, orient=tk.VERTICAL, command=self.note_text.yview)
        self.note_text.configure(yscrollcommand=note_scroll.set)
        note_scroll.grid(row=0, column=1, sticky=tk.NS)

    def _show_login_screen(self) -> None:
        self.dashboard_frame.pack_forget()
        self.login_frame.pack(fill=tk.BOTH, expand=True)

    def _show_dashboard_screen(self) -> None:
        self.login_frame.pack_forget()
        self.dashboard_frame.pack(fill=tk.BOTH, expand=True)
        self.dash_user_var.set(f"User: {self.client.username}")
        self.dash_status_var.set(f"Connected (TLS) -> {self.client.connected_host}:{self.client.connected_port}")

    # ------------------------------------------------------------------
    # Connection & authentication actions
    # ------------------------------------------------------------------

    def _parse_server_endpoint(self) -> tuple[str, int]:
        ip = self.ip_var.get().strip()
        if not ip:
            raise ValueError("Server IP address is required.")
        try:
            port = int(self.port_var.get().strip())
        except ValueError as exc:
            raise ValueError("Server port must be an integer between 1 and 65535.") from exc
        if not (1 <= port <= 65535):
            raise ValueError("Server port must be between 1 and 65535.")
        return ip, port

    def _on_test_connection(self) -> None:
        try:
            ip, port = self._parse_server_endpoint()
        except ValueError as exc:
            messagebox.showerror("Invalid Configuration", str(exc))
            return

        self.login_status_var.set("Status: Testing TLS connection...")

        def _work() -> None:
            try:
                self.client.connect(ip, port)
                pong = self.client.ping()
                self._post_ui(lambda: self.login_status_var.set(f"Status: TLS Connected (server time {pong.get('server_time')})"))
            except Exception as exc:
                self._post_ui(lambda err=str(exc): (
                    self.login_status_var.set(f"Status: Connection failed - {err}"),
                    messagebox.showerror("Connection Error", err),
                ))

        self._run_bg(_work)

    def _on_connect_login(self) -> None:
        try:
            ip, port = self._parse_server_endpoint()
        except ValueError as exc:
            messagebox.showerror("Invalid Input", str(exc))
            return
        username = self.username_var.get().strip()
        password = self.password_var.get()
        if not username or not password:
            messagebox.showerror("Missing Credentials", "Please enter both username and password.")
            return

        self.login_status_var.set("Status: Connecting & authenticating...")

        def _work() -> None:
            try:
                if not self.client.is_connected or self.client.connected_host != ip or self.client.connected_port != port:
                    self.client.connect(ip, port)
                self.client.login(username, password)
                self._post_ui(self._on_login_success)
            except Exception as exc:
                self._post_ui(lambda err=str(exc): (
                    self.login_status_var.set(f"Status: Login failed - {err}"),
                    messagebox.showerror("Login Failed", err),
                ))

        self._run_bg(_work)

    def _on_login_success(self) -> None:
        self.password_var.set("")
        self._current_folder = "/"
        self._show_dashboard_screen()
        self._append_notification_line(f"[Session] Logged in as '{self.client.username}' via TLS.")
        self.refresh_listing()

    def _on_register_dialog(self) -> None:
        try:
            ip, port = self._parse_server_endpoint()
        except ValueError as exc:
            messagebox.showerror("Invalid Input", str(exc))
            return

        dlg = _DialogForm(
            self.root,
            "Register New User",
            [
                ("username", "Username (3-32 chars):", False),
                ("password", "Password (min 4 chars):", True),
                ("confirm", "Confirm Password:", True),
            ],
        )
        if not dlg.result:
            return
        uname = dlg.result["username"].strip()
        pw1 = dlg.result["password"]
        pw2 = dlg.result["confirm"]
        if pw1 != pw2:
            messagebox.showerror("Registration Error", "Passwords do not match.")
            return

        self.login_status_var.set("Status: Registering user...")

        def _work() -> None:
            try:
                if not self.client.is_connected or self.client.connected_host != ip or self.client.connected_port != port:
                    self.client.connect(ip, port)
                user = self.client.register(uname, pw1)
                self._post_ui(lambda: (
                    self.username_var.set(user["username"]),
                    self.login_status_var.set(f"Status: Registered '{user['username']}'. You can now log in."),
                    messagebox.showinfo("Registration Successful", f"User '{user['username']}' registered."),
                ))
            except Exception as exc:
                self._post_ui(lambda err=str(exc): (
                    self.login_status_var.set(f"Status: Registration failed - {err}"),
                    messagebox.showerror("Registration Failed", err),
                ))

        self._run_bg(_work)

    def _on_logout(self) -> None:
        def _work() -> None:
            try:
                self.client.logout()
            except Exception:
                pass
            self._post_ui(lambda: (
                self.login_status_var.set("Status: Connected (logged out)"),
                self._show_login_screen(),
            ))

        self._run_bg(_work)

    def _on_disconnect(self) -> None:
        def _work() -> None:
            self.client.disconnect()
            self._post_ui(lambda: (
                self.login_status_var.set("Status: Disconnected"),
                self._show_login_screen(),
            ))

        self._run_bg(_work)

    def _handle_unexpected_disconnect(self, reason: str) -> None:
        self._post_ui(lambda: (
            self.dash_status_var.set("Disconnected"),
            self.login_status_var.set(f"Status: Disconnected ({reason})"),
            messagebox.showwarning("Connection Lost", f"Disconnected from server: {reason}"),
            self._show_login_screen(),
        ))

    # ------------------------------------------------------------------
    # Folder navigation & listing
    # ------------------------------------------------------------------

    def refresh_listing(self) -> None:
        self.navigate_to(self._current_folder)

    def navigate_to(self, folder_path: str, password: str | None = None) -> None:
        def _work() -> None:
            try:
                listing = self.client.list_folder(folder_path, password=password)
                self._post_ui(lambda: self._render_listing(listing))
            except ClientRequestError as exc:
                if exc.error_code in ("PASSWORD_REQUIRED", "WRONG_RESOURCE_PASSWORD"):
                    locked_path = exc.payload.get("resource_path") or folder_path
                    self._post_ui(lambda lp=locked_path, err=str(exc): self._prompt_unlock_and_retry(
                        "folder", lp, err, lambda pw: self.navigate_to(folder_path, password=pw)
                    ))
                else:
                    self._post_ui(lambda err=str(exc): messagebox.showerror("Folder Error", err))
            except Exception as exc:
                self._post_ui(lambda err=str(exc): messagebox.showerror("Error", err))

        self._run_bg(_work)

    def _prompt_unlock_and_retry(
        self,
        resource_type: str,
        resource_path: str,
        prompt_message: str,
        retry_fn: Callable[[str], None],
    ) -> None:
        pw = simpledialog.askstring(
            "Password Required",
            f"{prompt_message}\n\nEnter password for {resource_type} '{resource_path}':",
            show="*",
            parent=self.root,
        )
        if pw is None:
            return

        def _verify_and_retry() -> None:
            try:
                self.client.verify_password(resource_type, resource_path, pw)
                self._post_ui(lambda: retry_fn(pw))
            except Exception as exc:
                self._post_ui(lambda err=str(exc): messagebox.showerror("Access Denied", err))

        self._run_bg(_verify_and_retry)

    def _render_listing(self, listing: dict[str, Any]) -> None:
        self._current_folder = listing["folder_path"]
        self.path_var.set(self._current_folder)
        self.tree.delete(*self.tree.get_children())
        self._listing_items.clear()

        for folder in listing.get("folders", []):
            iid = f"dir:{folder['virtual_path']}"
            self._listing_items[iid] = {"kind": "folder", **folder}
            self.tree.insert(
                "",
                tk.END,
                iid=iid,
                values=(
                    f"[DIR] {folder['name']}",
                    "Folder",
                    "-",
                    folder.get("created_at", ""),
                    folder.get("owner", ""),
                    "Protected" if folder.get("is_protected") else "Public",
                ),
            )

        for file_item in listing.get("files", []):
            iid = f"file:{file_item['virtual_path']}"
            self._listing_items[iid] = {"kind": "file", **file_item}
            self.tree.insert(
                "",
                tk.END,
                iid=iid,
                values=(
                    file_item["filename"],
                    file_item["file_type"],
                    format_bytes(int(file_item["file_size"])),
                    file_item["source_created_at"],
                    file_item["uploader_username"],
                    "Protected" if file_item.get("is_protected") else "Public",
                ),
            )

    def _on_tree_double_click(self, _event: tk.Event[Any]) -> None:
        item = self._get_selected_browser_item()
        if item and item["kind"] == "folder":
            self.navigate_to(item["virtual_path"])

    def _on_go_up(self) -> None:
        if self._current_folder == "/":
            return
        idx = self._current_folder.rfind("/")
        parent = self._current_folder[:idx] if idx > 0 else "/"
        self.navigate_to(parent)

    def _get_selected_browser_item(self) -> dict[str, Any] | None:
        sel = self.tree.selection()
        if not sel:
            return None
        return self._listing_items.get(sel[0])

    # ------------------------------------------------------------------
    # File & folder operations
    # ------------------------------------------------------------------

    def _on_upload(self) -> None:
        local_path = filedialog.askopenfilename(title="Select File to Upload", parent=self.root)
        if not local_path:
            return
        protect = messagebox.askyesno(
            "Password Protection",
            "Do you want to protect this uploaded file with a password?",
            parent=self.root,
        )
        password: str | None = None
        if protect:
            password = simpledialog.askstring(
                "Set File Password",
                "Enter password (min 4 characters):",
                show="*",
                parent=self.root,
            )
            if not password:
                return

        dest_folder = self._current_folder

        def _work() -> None:
            try:
                meta = self.transfer_manager.upload_file(
                    local_path=local_path,
                    remote_folder=dest_folder,
                    password=password,
                    progress_cb=self._on_progress_update,
                )
                self._post_ui(lambda: (
                    self.refresh_listing(),
                    messagebox.showinfo("Upload Complete", f"Uploaded '{meta['filename']}' ({meta['file_size']} bytes)."),
                ))
            except Exception as exc:
                self._post_ui(lambda err=str(exc): messagebox.showerror("Upload Failed", err))

        self._run_bg(_work)

    def _on_download_selected(self) -> None:
        item = self._get_selected_browser_item()
        if not item or item["kind"] != "file":
            messagebox.showinfo("Select File", "Please select a file to download.")
            return
        self._start_download_flow(item["virtual_path"], item["filename"])

    def _start_download_flow(self, remote_path: str, filename: str, password: str | None = None) -> None:
        default_dir = Path(self.config.default_download_dir)
        default_dir.mkdir(parents=True, exist_ok=True)
        dest_path = filedialog.asksaveasfilename(
            title="Save Downloaded File As",
            initialdir=str(default_dir),
            initialfile=filename,
            parent=self.root,
        )
        if not dest_path:
            return
        dest = Path(dest_path)
        overwrite = False
        if dest.exists():
            overwrite = messagebox.askyesno(
                "Confirm Overwrite",
                f"File '{dest.name}' already exists locally. Overwrite it?",
                parent=self.root,
            )
            if not overwrite:
                return

        self._execute_download(remote_path, dest, overwrite=overwrite, password=password)

    def _execute_download(
        self,
        remote_path: str,
        dest: Path,
        overwrite: bool,
        password: str | None = None,
    ) -> None:
        def _work() -> None:
            try:
                meta = self.transfer_manager.download_file(
                    remote_path=remote_path,
                    local_dest_path=dest,
                    password=password,
                    overwrite=overwrite,
                    progress_cb=self._on_progress_update,
                )
                self._post_ui(lambda: messagebox.showinfo(
                    "Download Complete",
                    f"Downloaded '{meta['filename']}' to:\n{dest}\n\nSHA-256 verified.",
                ))
            except ClientRequestError as exc:
                if exc.error_code in ("PASSWORD_REQUIRED", "WRONG_RESOURCE_PASSWORD"):
                    res_type = exc.payload.get("resource_type") or "file"
                    res_path = exc.payload.get("resource_path") or remote_path
                    self._post_ui(lambda rt=res_type, rp=res_path, err=str(exc): self._prompt_unlock_and_retry(
                        rt, rp, err, lambda pw: self._execute_download(remote_path, dest, overwrite=overwrite, password=pw)
                    ))
                else:
                    self._post_ui(lambda err=str(exc): messagebox.showerror("Download Failed", err))
            except Exception as exc:
                self._post_ui(lambda err=str(exc): messagebox.showerror("Download Failed", err))

        self._run_bg(_work)

    def _on_create_file(self) -> None:
        dlg = _DialogForm(
            self.root,
            "Create New File",
            [
                ("filename", "Filename:", False),
                ("content", "Initial Text (leave blank for empty):", False),
                ("password", "Optional Password:", True),
            ],
        )
        if not dlg.result:
            return
        fname = dlg.result["filename"].strip()
        content = dlg.result["content"]
        pw = dlg.result["password"] or None
        folder = self._current_folder

        def _work() -> None:
            try:
                self.client.create_file(folder, fname, content=content, password=pw)
                self._post_ui(self.refresh_listing)
            except Exception as exc:
                self._post_ui(lambda err=str(exc): messagebox.showerror("Create File Failed", err))

        self._run_bg(_work)

    def _on_create_folder(self) -> None:
        dlg = _DialogForm(
            self.root,
            "Create Folder",
            [
                ("name", "Folder Name:", False),
                ("password", "Optional Password:", True),
            ],
        )
        if not dlg.result:
            return
        name = dlg.result["name"].strip()
        pw = dlg.result["password"] or None
        parent = self._current_folder

        def _work() -> None:
            try:
                self.client.create_folder(parent, name, password=pw)
                self._post_ui(self.refresh_listing)
            except Exception as exc:
                self._post_ui(lambda err=str(exc): messagebox.showerror("Create Folder Failed", err))

        self._run_bg(_work)

    def _on_create_nested_folders(self) -> None:
        dlg = _DialogForm(
            self.root,
            "Create Nested Folders",
            [
                ("path", "Nested Path (e.g. /Documents/University/Networking):", False),
                ("password", "Optional Leaf Folder Password:", True),
            ],
        )
        if not dlg.result:
            return
        raw_path = dlg.result["path"].strip()
        if not raw_path:
            return
        if not raw_path.startswith("/"):
            target = f"/{raw_path}" if self._current_folder == "/" else f"{self._current_folder}/{raw_path}"
        else:
            target = raw_path
        pw = dlg.result["password"] or None

        def _work() -> None:
            try:
                self.client.create_folders_recursive(target, password=pw)
                self._post_ui(self.refresh_listing)
            except Exception as exc:
                self._post_ui(lambda err=str(exc): messagebox.showerror("Create Nested Folders Failed", err))

        self._run_bg(_work)

    def _on_delete_file(self) -> None:
        item = self._get_selected_browser_item()
        if not item or item["kind"] != "file":
            messagebox.showinfo("Select File", "Please select a file to delete.")
            return
        if not messagebox.askyesno("Confirm Deletion", f"Delete file '{item['virtual_path']}'?"):
            return

        def _work() -> None:
            try:
                self.client.delete_file(item["virtual_path"])
                self._post_ui(self.refresh_listing)
            except ClientRequestError as exc:
                if exc.error_code in ("PASSWORD_REQUIRED", "WRONG_RESOURCE_PASSWORD"):
                    self._post_ui(lambda err=str(exc): self._prompt_unlock_and_retry(
                        "file", item["virtual_path"], err, lambda _pw: self._on_delete_file_confirmed(item["virtual_path"])
                    ))
                else:
                    self._post_ui(lambda err=str(exc): messagebox.showerror("Delete File Failed", err))
            except Exception as exc:
                self._post_ui(lambda err=str(exc): messagebox.showerror("Delete File Failed", err))

        self._run_bg(_work)

    def _on_delete_file_confirmed(self, vpath: str) -> None:
        def _work() -> None:
            try:
                self.client.delete_file(vpath)
                self._post_ui(self.refresh_listing)
            except Exception as exc:
                self._post_ui(lambda err=str(exc): messagebox.showerror("Delete File Failed", err))

        self._run_bg(_work)

    def _on_delete_folder(self) -> None:
        item = self._get_selected_browser_item()
        if not item or item["kind"] != "folder":
            messagebox.showinfo("Select Folder", "Please select a folder to delete.")
            return
        vpath = item["virtual_path"]
        if not messagebox.askyesno("Confirm Folder Deletion", f"Delete folder '{vpath}'?"):
            return
        self._attempt_delete_folder(vpath, recursive=False)

    def _attempt_delete_folder(self, vpath: str, recursive: bool) -> None:
        def _work() -> None:
            try:
                self.client.delete_folder(vpath, recursive=recursive)
                self._post_ui(self.refresh_listing)
            except ClientRequestError as exc:
                if exc.error_code == "FOLDER_NOT_EMPTY" and not recursive:
                    self._post_ui(lambda: self._confirm_recursive_delete(vpath))
                elif exc.error_code in ("PASSWORD_REQUIRED", "WRONG_RESOURCE_PASSWORD"):
                    rp = exc.payload.get("resource_path") or vpath
                    rt = exc.payload.get("resource_type") or "folder"
                    self._post_ui(lambda rtype=rt, rpath=rp, err=str(exc): self._prompt_unlock_and_retry(
                        rtype, rpath, err, lambda _pw: self._attempt_delete_folder(vpath, recursive=recursive)
                    ))
                else:
                    self._post_ui(lambda err=str(exc): messagebox.showerror("Delete Folder Failed", err))
            except Exception as exc:
                self._post_ui(lambda err=str(exc): messagebox.showerror("Delete Folder Failed", err))

        self._run_bg(_work)

    def _confirm_recursive_delete(self, vpath: str) -> None:
        if messagebox.askyesno(
            "Folder Not Empty",
            f"Folder '{vpath}' is not empty.\nRecursively delete it and all its contents?",
            icon=messagebox.WARNING,
        ):
            self._attempt_delete_folder(vpath, recursive=True)

    # ------------------------------------------------------------------
    # Password management & metadata inspection
    # ------------------------------------------------------------------

    def _on_set_password(self) -> None:
        item = self._get_selected_browser_item()
        if not item:
            messagebox.showinfo("Select Resource", "Select a file or folder you own.")
            return
        pw = simpledialog.askstring("Set Password", f"Enter new password for {item['virtual_path']}:", show="*", parent=self.root)
        if not pw:
            return

        def _work() -> None:
            try:
                self.client.set_password(item["kind"], item["virtual_path"], pw)
                self._post_ui(lambda: (
                    self.refresh_listing(),
                    messagebox.showinfo("Password Set", f"Protection enabled on {item['virtual_path']}."),
                ))
            except Exception as exc:
                self._post_ui(lambda err=str(exc): messagebox.showerror("Set Password Failed", err))

        self._run_bg(_work)

    def _on_change_password(self) -> None:
        item = self._get_selected_browser_item()
        if not item:
            messagebox.showinfo("Select Resource", "Select a protected file or folder you own.")
            return
        dlg = _DialogForm(
            self.root,
            "Change Resource Password",
            [
                ("old_pw", "Current Password:", True),
                ("new_pw", "New Password:", True),
            ],
        )
        if not dlg.result:
            return

        def _work() -> None:
            try:
                self.client.set_password(
                    item["kind"],
                    item["virtual_path"],
                    dlg.result["new_pw"],
                    old_password=dlg.result["old_pw"],
                )
                self._post_ui(lambda: (
                    self.refresh_listing(),
                    messagebox.showinfo("Password Changed", f"Password updated for {item['virtual_path']}."),
                ))
            except Exception as exc:
                self._post_ui(lambda err=str(exc): messagebox.showerror("Change Password Failed", err))

        self._run_bg(_work)

    def _on_remove_password(self) -> None:
        item = self._get_selected_browser_item()
        if not item:
            messagebox.showinfo("Select Resource", "Select a protected file or folder you own.")
            return
        pw = simpledialog.askstring(
            "Remove Password",
            f"Enter current password to unprotect {item['virtual_path']}:",
            show="*",
            parent=self.root,
        )
        if not pw:
            return

        def _work() -> None:
            try:
                self.client.remove_password(item["kind"], item["virtual_path"], pw)
                self._post_ui(lambda: (
                    self.refresh_listing(),
                    messagebox.showinfo("Password Removed", f"Protection removed from {item['virtual_path']}."),
                ))
            except Exception as exc:
                self._post_ui(lambda err=str(exc): messagebox.showerror("Remove Password Failed", err))

        self._run_bg(_work)

    def _on_view_metadata(self) -> None:
        item = self._get_selected_browser_item()
        if not item or item["kind"] != "file":
            messagebox.showinfo("Select File", "Please select a file to view its metadata.")
            return
        self._fetch_and_show_metadata(item["virtual_path"])

    def _fetch_and_show_metadata(self, vpath: str, password: str | None = None) -> None:
        def _work() -> None:
            try:
                meta = self.client.get_metadata(vpath, password=password)
                text = "\n".join([
                    f"File ID:            {meta['file_id']}",
                    f"Filename:           {meta['filename']}",
                    f"File Type:          {meta['file_type']}",
                    f"File Size:          {meta['file_size']} bytes ({format_bytes(int(meta['file_size']))})",
                    f"Creation Time (Src):{meta['source_created_at']}",
                    f"Uploaded Time (Srv):{meta['uploaded_at']}",
                    f"Modified Time:      {meta['modified_at']}",
                    f"Uploader / Owner:   {meta['uploader_username']}",
                    f"Virtual Path:       {meta['virtual_path']}",
                    f"Storage Path:       {meta['relative_storage_path']}",
                    f"Protected:          {'Yes' if meta['is_protected'] else 'No'}",
                    f"SHA-256:            {meta['sha256']}",
                ])
                self._post_ui(lambda: messagebox.showinfo("File Metadata", text, parent=self.root))
            except ClientRequestError as exc:
                if exc.error_code in ("PASSWORD_REQUIRED", "WRONG_RESOURCE_PASSWORD"):
                    rt = exc.payload.get("resource_type") or "file"
                    rp = exc.payload.get("resource_path") or vpath
                    self._post_ui(lambda rtype=rt, rpath=rp, err=str(exc): self._prompt_unlock_and_retry(
                        rtype, rpath, err, lambda pw: self._fetch_and_show_metadata(vpath, password=pw)
                    ))
                else:
                    self._post_ui(lambda err=str(exc): messagebox.showerror("Metadata Error", err))
            except Exception as exc:
                self._post_ui(lambda err=str(exc): messagebox.showerror("Metadata Error", err))

        self._run_bg(_work)

    # ------------------------------------------------------------------
    # Search actions
    # ------------------------------------------------------------------

    def _on_search(self) -> None:
        filters: dict[str, Any] = {
            "filename": self.s_filename.get().strip(),
            "file_type": self.s_type.get().strip(),
            "uploader": self.s_uploader.get().strip(),
            "folder_path": self.s_folder.get().strip(),
            "date_from": self.s_date_from.get().strip(),
            "date_to": self.s_date_to.get().strip(),
        }
        for key, var in (("min_size", self.s_min_size), ("max_size", self.s_max_size)):
            raw = var.get().strip()
            if raw:
                try:
                    filters[key] = int(raw)
                except ValueError:
                    messagebox.showerror("Invalid Search Filter", f"{key} must be an integer byte count.")
                    return

        def _work() -> None:
            try:
                results = self.client.search(**filters)
                self._post_ui(lambda: self._render_search_results(results))
            except Exception as exc:
                self._post_ui(lambda err=str(exc): messagebox.showerror("Search Failed", err))

        self._run_bg(_work)

    def _on_clear_search(self) -> None:
        for var in (
            self.s_filename, self.s_type, self.s_uploader,
            self.s_min_size, self.s_max_size, self.s_date_from,
            self.s_date_to, self.s_folder,
        ):
            var.set("")
        self.search_tree.delete(*self.search_tree.get_children())
        self._search_items.clear()

    def _render_search_results(self, results: list[dict[str, Any]]) -> None:
        self.search_tree.delete(*self.search_tree.get_children())
        self._search_items.clear()
        for item in results:
            iid = item["virtual_path"]
            self._search_items[iid] = item
            self.search_tree.insert(
                "",
                tk.END,
                iid=iid,
                values=(
                    item["filename"],
                    item["file_type"],
                    format_bytes(int(item["file_size"])),
                    item["source_created_at"],
                    item["uploader_username"],
                    item["folder_path"],
                    "Protected" if item.get("is_protected") else "Public",
                ),
            )

    def _on_download_search_selected(self) -> None:
        sel = self.search_tree.selection()
        if not sel:
            messagebox.showinfo("Select Result", "Please select a file from search results.")
            return
        item = self._search_items.get(sel[0])
        if item:
            self._start_download_flow(item["virtual_path"], item["filename"])

    def _on_metadata_search_selected(self) -> None:
        sel = self.search_tree.selection()
        if not sel:
            messagebox.showinfo("Select Result", "Please select a file from search results.")
            return
        item = self._search_items.get(sel[0])
        if item:
            self._fetch_and_show_metadata(item["virtual_path"])

    # ------------------------------------------------------------------
    # Progress & notifications rendering
    # ------------------------------------------------------------------

    def _on_progress_update(self, prog: dict[str, Any]) -> None:
        def _apply() -> None:
            tx_type = prog.get("transfer_type", "TRANSFER")
            fname = prog.get("filename", "-")
            transferred = int(prog.get("bytes_transferred", 0))
            total = int(prog.get("total_bytes", 0))
            pct = float(prog.get("percent", 0.0))
            speed = float(prog.get("speed_bps", 0.0))
            status = prog.get("status", "IN_PROGRESS")
            err = prog.get("error_message")

            self.tx_type_var.set(f"Type: {tx_type}")
            self.tx_file_var.set(f"File: {fname}")
            self.tx_progress_var.set(pct)
            self.tx_bytes_var.set(f"{format_bytes(transferred)} / {format_bytes(total)} ({pct:.1f}%)")
            self.tx_speed_var.set(f"Speed: {format_bytes(int(speed))}/s")
            self.tx_status_var.set(f"Status: {status}" + (f" ({err})" if err else ""))

        self._post_ui(_apply)

    def _append_notification_line(self, line: str) -> None:
        self.note_text.configure(state=tk.NORMAL)
        self.note_text.insert(tk.END, line + "\n")
        self.note_text.see(tk.END)
        self.note_text.configure(state=tk.DISABLED)

    def _on_close(self) -> None:
        try:
            self.client.disconnect()
        except Exception:
            pass
        self.root.destroy()
