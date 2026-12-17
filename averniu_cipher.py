# -*- coding: utf-8 -*-
import os
import sys
import hmac
import hashlib
import random
import struct
import threading
import Tkinter as tk
import ttk
import tkFileDialog as filedialog
import tkMessageBox as messagebox


# ==========================================
# 1. AVERNIU CIPHER ENGINE (Python 2.7 Ready)
# ==========================================

def _derive_subkeys(master_key, salt):
    """Derive three independent 32-byte keys (stream, shuffle, auth) from the unique key."""
    if isinstance(master_key, unicode):
        master_key = master_key.encode("utf-8")
    material = hashlib.pbkdf2_hmac("sha256", master_key, salt, 120000, dklen=96)
    return material[:32], material[32:64], material[64:96]


def _generate_keystream(stream_key, length):
    """Produce a deterministic pseudo-random byte stream using HMAC-SHA256 in counter mode."""
    stream = bytearray()
    counter = 0
    while len(stream) < length:
        counter_bytes = struct.pack(">Q", counter)
        block = hmac.new(stream_key, counter_bytes, hashlib.sha256).digest()
        stream.extend(block)
        counter += 1
    return bytes(stream[:length])


def _permute_bytes(data, perm_key, reverse=False):
    """Shuffle or unshuffle 4KB blocks (plus remainder) using a key-seeded permutation."""
    block_size = 4096
    total = len(data)
    if total <= block_size:
        indices = list(range(total))
        seed_val = int(perm_key.encode("hex"), 16)
        rng = random.Random(seed_val)
        rng.shuffle(indices)
        out = bytearray(total)
        for new_idx, old_idx in enumerate(indices):
            if not reverse:
                out[new_idx] = data[old_idx]
            else:
                out[old_idx] = data[new_idx]
        return out

    num_blocks = total // block_size
    remainder = data[num_blocks * block_size:]
    indices = list(range(num_blocks))
    seed_val = int(perm_key.encode("hex"), 16)
    rng = random.Random(seed_val)
    rng.shuffle(indices)

    out = bytearray(num_blocks * block_size)
    for new_idx, old_idx in enumerate(indices):
        src_idx = old_idx if not reverse else new_idx
        dst_idx = new_idx if not reverse else old_idx
        out[dst_idx * block_size:(dst_idx + 1) * block_size] = data[src_idx * block_size:(src_idx + 1) * block_size]

    out.extend(remainder)
    return out


def generate_unique_key():
    """Generate a fresh 256-bit OS-random key."""
    return os.urandom(32).encode("hex")


def encrypt_bytes(plaintext, unique_key):
    """Encrypt raw bytes and attach a unique 16-byte salt + 32-byte HMAC integrity tag."""
    salt = os.urandom(16)
    stream_key, perm_key, auth_key = _derive_subkeys(unique_key, salt)

    # Layer 1: XOR with cryptographic keystream
    keystream = bytearray(_generate_keystream(stream_key, len(plaintext)))
    plain_arr = bytearray(plaintext)
    xored = bytearray(b ^ k for b, k in zip(plain_arr, keystream))

    # Layer 2: Key-dependent block permutation
    ciphertext = bytes(_permute_bytes(xored, perm_key, reverse=False))

    # Layer 3: HMAC-SHA256 tag over (salt + ciphertext) to verify key & detect tampering
    mac = hmac.new(auth_key, salt + ciphertext, hashlib.sha256).digest()
    return salt + mac + ciphertext


def decrypt_bytes(package, unique_key):
    """Verify HMAC tag first; raise ValueError if key is wrong or data was modified."""
    if len(package) < 48:
        raise ValueError("Invalid encrypted payload (too short).")

    salt = package[:16]
    stored_mac = package[16:48]
    ciphertext = bytearray(package[48:])

    stream_key, perm_key, auth_key = _derive_subkeys(unique_key, salt)

    # Constant-time MAC verification before touching ciphertext
    expected_mac = hmac.new(auth_key, salt + bytes(ciphertext), hashlib.sha256).digest()
    if not hmac.compare_digest(stored_mac, expected_mac):
        raise ValueError("Access Denied: Wrong key or corrupted payload.")

    # Reverse Layer 2 (Unshuffle) -> Reverse Layer 1 (XOR)
    xored = _permute_bytes(ciphertext, perm_key, reverse=True)
    keystream = bytearray(_generate_keystream(stream_key, len(xored)))
    return bytes(bytearray(b ^ k for b, k in zip(xored, keystream)))


# ==========================================
# 2. STANDALONE RUNNER STUB TEMPLATE
# ==========================================

RUNNER_STUB_TEMPLATE = '''# -*- coding: utf-8 -*-
import os
import hmac
import hashlib
import random
import struct
import Tkinter as tk
import tkFileDialog as filedialog
import tkMessageBox as messagebox

AVC_FILENAME = %r

def _derive_subkeys(master_key, salt):
    if isinstance(master_key, unicode):
        master_key = master_key.encode("utf-8")
    material = hashlib.pbkdf2_hmac("sha256", master_key, salt, 120000, dklen=96)
    return material[:32], material[32:64], material[64:96]

def _generate_keystream(stream_key, length):
    stream = bytearray()
    counter = 0
    while len(stream) < length:
        counter_bytes = struct.pack(">Q", counter)
        block = hmac.new(stream_key, counter_bytes, hashlib.sha256).digest()
        stream.extend(block)
        counter += 1
    return bytes(stream[:length])

def _permute_bytes(data, perm_key, reverse=False):
    block_size = 4096
    total = len(data)
    if total <= block_size:
        indices = list(range(total))
        seed_val = int(perm_key.encode("hex"), 16)
        rng = random.Random(seed_val)
        rng.shuffle(indices)
        out = bytearray(total)
        for new_idx, old_idx in enumerate(indices):
            if not reverse:
                out[new_idx] = data[old_idx]
            else:
                out[old_idx] = data[new_idx]
        return out
    num_blocks = total // block_size
    remainder = data[num_blocks * block_size:]
    indices = list(range(num_blocks))
    seed_val = int(perm_key.encode("hex"), 16)
    rng = random.Random(seed_val)
    rng.shuffle(indices)
    out = bytearray(num_blocks * block_size)
    for new_idx, old_idx in enumerate(indices):
        src_idx = old_idx if not reverse else new_idx
        dst_idx = new_idx if not reverse else old_idx
        out[dst_idx * block_size:(dst_idx + 1) * block_size] = data[src_idx * block_size:(src_idx + 1) * block_size]
    out.extend(remainder)
    return out

def decrypt_bytes(package, unique_key):
    if len(package) < 48:
        raise ValueError("Invalid encrypted payload.")
    salt = package[:16]
    stored_mac = package[16:48]
    ciphertext = bytearray(package[48:])
    stream_key, perm_key, auth_key = _derive_subkeys(unique_key, salt)
    expected_mac = hmac.new(auth_key, salt + bytes(ciphertext), hashlib.sha256).digest()
    if not hmac.compare_digest(stored_mac, expected_mac):
        raise ValueError("Access Denied: Wrong key or tampered .avc file.")
    xored = _permute_bytes(ciphertext, perm_key, reverse=True)
    keystream = bytearray(_generate_keystream(stream_key, len(xored)))
    return bytes(bytearray(b ^ k for b, k in zip(xored, keystream)))

def launch_stub():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    avc_path = os.path.join(base_dir, AVC_FILENAME)
    if not os.path.exists(avc_path):
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Missing File", "Could not find encrypted file:\\n" + avc_path)
        return

    root = tk.Tk()
    root.title("Averniu Cipher - Protected Script Launcher")
    root.geometry("460x190")
    root.configure(bg="#12141a")
    root.resizable(False, False)

    tk.Label(root, text="AVERNIU PROTECTED LAUNCHER", font=("Segoe UI", 12, "bold"), fg="#60a5fa", bg="#12141a").pack(pady=(14, 4))
    tk.Label(root, text="Target: " + AVC_FILENAME, font=("Segoe UI", 9), fg="#9ca3af", bg="#12141a").pack()

    key_var = tk.StringVar()
    auto_key = avc_path[:-4] + ".key" if avc_path.endswith(".avc") else avc_path + ".key"
    if os.path.exists(auto_key):
        with open(auto_key, "r") as f:
            key_var.set(f.read().strip())

    entry = tk.Entry(root, textvariable=key_var, font=("Consolas", 10), bg="#0f1117", fg="#fbbf24", insertbackground="#fbbf24", relief="flat")
    entry.pack(fill="x", padx=24, pady=12, ipady=6)

    def browse_key():
        kp = filedialog.askopenfilename(title="Select .key File", filetypes=[("Key Files", "*.key"), ("All Files", "*.*")])
        if kp:
            with open(kp, "r") as f:
                key_var.set(f.read().strip())

    def unlock_and_run():
        key = key_var.get().strip()
        if not key:
            messagebox.showwarning("Key Required", "Enter the decryption key or load a .key file.")
            return
        try:
            with open(avc_path, "rb") as f:
                pkg = f.read()
            code = decrypt_bytes(pkg, key)
            root.destroy()
            sandbox = {"__name__": "__main__", "__file__": avc_path}
            exec(code, sandbox)
        except Exception as err:
            messagebox.showerror("Launch Failed", str(err))

    btn_row = tk.Frame(root, bg="#12141a")
    btn_row.pack(fill="x", padx=24)
    tk.Button(btn_row, text="Load .key File", command=browse_key, bg="#2b3245", fg="#ffffff", relief="flat", padx=12, pady=6).pack(side="left")
    tk.Button(btn_row, text="Unlock & Run in RAM", command=unlock_and_run, bg="#059669", fg="#ffffff", font=("Segoe UI", 9, "bold"), relief="flat", padx=14, pady=6).pack(side="right")

    root.mainloop()

if __name__ == "__main__":
    launch_stub()
'''


# ==========================================
# 3. AVERNIU CIPHER GUI APPLICATION
# ==========================================

class AverniuCipherApp(tk.Tk):
    def __init__(self):
        tk.Tk.__init__(self)
        self.title("Averniu Cipher - Per-Item & Folder Key Vault")
        self.geometry("760x680")
        self.minsize(680, 600)
        self.configure(bg="#12141a")

        # Task state & cancellation tracking
        self.is_busy = False
        self.cancel_event = threading.Event()
        self.action_buttons = []

        self._setup_styles()
        self._build_ui()

    def _setup_styles(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TNotebook", background="#12141a", borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background="#1e222d",
            foreground="#a0a8b8",
            padding=[16, 8],
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", "#2b3245")],
            foreground=[("selected", "#ffffff")],
        )
        style.configure(
            "Averniu.Horizontal.TProgressbar",
            troughcolor="#0f1117",
            background="#2563eb",
            borderwidth=0,
            thickness=6,
        )

    def _build_ui(self):
        header = tk.Frame(self, bg="#12141a")
        header.pack(fill="x", padx=20, pady=(16, 8))

        tk.Label(
            header,
            text="AVERNIU CIPHER",
            font=("Segoe UI", 16, "bold"),
            fg="#60a5fa",
            bg="#12141a",
        ).pack(side="left")

        tk.Label(
            header,
            text="256-Bit Unique Key Encryption + HMAC Auth",
            font=("Segoe UI", 9),
            fg="#8b949e",
            bg="#12141a",
        ).pack(side="right", pady=6)

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=20, pady=(0, 8))

        self.text_tab = tk.Frame(notebook, bg="#181b23")
        self.file_tab = tk.Frame(notebook, bg="#181b23")
        notebook.add(self.text_tab, text="  Text & Code Locker  ")
        notebook.add(self.file_tab, text="  File & Folder Locker (.avc / .key)  ")

        self._build_text_tab()
        self._build_file_tab()

        # Progress bar + Cancel bar above status bar
        control_bar = tk.Frame(self, bg="#12141a")
        control_bar.pack(fill="x", padx=20, pady=(0, 8))

        self.progress = ttk.Progressbar(
            control_bar,
            style="Averniu.Horizontal.TProgressbar",
            mode="determinate",
            maximum=100,
            value=0,
        )
        self.progress.pack(side="left", fill="x", expand=True, padx=(0, 12), pady=6)

        self.cancel_btn = tk.Button(
            control_bar,
            text="Cancel Active Task",
            command=self._cancel_task,
            bg="#374151",
            fg="#9ca3af",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=12,
            pady=4,
            state="disabled",
        )
        self.cancel_btn.pack(side="right")

        self.status_var = tk.StringVar(
            value="Averniu Cipher Ready - Unique keys generated automatically per lock."
        )
        tk.Label(
            self,
            textvariable=self.status_var,
            anchor="w",
            font=("Segoe UI", 9),
            fg="#9ca3af",
            bg="#0d0f14",
            padx=12,
            pady=6,
        ).pack(fill="x", side="bottom")

    def _build_text_tab(self):
        pad = {"padx": 16, "pady": 6}

        tk.Label(
            self.text_tab,
            text="Code / Text Input (Plaintext to Lock OR Hex Payload to Unlock):",
            font=("Segoe UI", 9, "bold"),
            fg="#d1d5db",
            bg="#181b23",
        ).pack(anchor="w", padx=16, pady=(14, 2))

        self.text_box = tk.Text(
            self.text_tab,
            height=11,
            bg="#0f1117",
            fg="#e5e7eb",
            insertbackground="#60a5fa",
            font=("Consolas", 10),
            relief="flat",
            padx=10,
            pady=10,
        )
        self.text_box.pack(fill="both", expand=True, **pad)

        key_frame = tk.Frame(self.text_tab, bg="#181b23")
        key_frame.pack(fill="x", **pad)

        tk.Label(
            key_frame,
            text="Unique Key:",
            font=("Segoe UI", 9, "bold"),
            fg="#fbbf24",
            bg="#181b23",
        ).pack(side="left", padx=(0, 8))

        self.key_var = tk.StringVar()
        self.key_entry = tk.Entry(
            key_frame,
            textvariable=self.key_var,
            font=("Consolas", 10),
            bg="#0f1117",
            fg="#fbbf24",
            insertbackground="#fbbf24",
            relief="flat",
        )
        self.key_entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))

        tk.Button(
            key_frame,
            text="Copy Key",
            command=self._copy_key,
            bg="#2b3245",
            fg="#ffffff",
            relief="flat",
            padx=12,
            pady=4,
            cursor="hand2",
        ).pack(side="right")

        btn_frame = tk.Frame(self.text_tab, bg="#181b23")
        btn_frame.pack(fill="x", padx=16, pady=(8, 16))

        btn_enc_text = tk.Button(
            btn_frame,
            text="Encrypt & Generate Unique Key",
            command=self._encrypt_text,
            bg="#2563eb",
            fg="#ffffff",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=16,
            pady=8,
            cursor="hand2",
        )
        btn_enc_text.pack(side="left", padx=(0, 10))
        self.action_buttons.append(btn_enc_text)

        btn_dec_text = tk.Button(
            btn_frame,
            text="Decrypt With Key",
            command=self._decrypt_text,
            bg="#059669",
            fg="#ffffff",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=16,
            pady=8,
            cursor="hand2",
        )
        btn_dec_text.pack(side="left")
        self.action_buttons.append(btn_dec_text)

        btn_clear = tk.Button(
            btn_frame,
            text="Clear",
            command=self._clear_text_tab,
            bg="#374151",
            fg="#e5e7eb",
            font=("Segoe UI", 9),
            relief="flat",
            padx=12,
            pady=8,
            cursor="hand2",
        )
        btn_clear.pack(side="right")
        self.action_buttons.append(btn_clear)

    def _build_file_tab(self):
        container = tk.Frame(self.file_tab, bg="#181b23")
        container.pack(expand=True, fill="both", padx=30, pady=20)

        tk.Label(
            container,
            text="Single File, Whole-Folder & Executable Launcher Builder",
            font=("Segoe UI", 13, "bold"),
            fg="#f3f4f6",
            bg="#181b23",
        ).pack(anchor="w", pady=(0, 4))

        tk.Label(
            container,
            text=(
                "- Single File: Creates <file>.avc + <file>.key.\n"
                "- Whole Folder: Locks ALL files inside with ONE shared key (averniu_folder.key) and removes originals.\n"
                "- Executable Launcher: Builds double-clickable launchers for Averniu Cipher or any encrypted .avc script."
            ),
            justify="left",
            font=("Segoe UI", 9),
            fg="#9ca3af",
            bg="#181b23",
        ).pack(anchor="w", pady=(0, 14))

        btn_f_enc = tk.Button(
            container,
            text="1. Encrypt Single File (Generates .avc + .key)",
            command=self._encrypt_file,
            bg="#2563eb",
            fg="#ffffff",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=18,
            pady=10,
            cursor="hand2",
        )
        btn_f_enc.pack(fill="x", pady=(0, 8))
        self.action_buttons.append(btn_f_enc)

        btn_f_dec = tk.Button(
            container,
            text="2. Decrypt Single .avc File + Matching .key File",
            command=self._decrypt_file,
            bg="#059669",
            fg="#ffffff",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=18,
            pady=10,
            cursor="hand2",
        )
        btn_f_dec.pack(fill="x", pady=(0, 16))
        self.action_buttons.append(btn_f_dec)

        btn_d_enc = tk.Button(
            container,
            text="3. Encrypt Entire Folder (One Key for All Files Inside)",
            command=self._encrypt_folder,
            bg="#1d4ed8",
            fg="#ffffff",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=18,
            pady=10,
            cursor="hand2",
        )
        btn_d_enc.pack(fill="x", pady=(0, 8))
        self.action_buttons.append(btn_d_enc)

        btn_d_dec = tk.Button(
            container,
            text="4. Decrypt Entire Folder Using Its Single .key File",
            command=self._decrypt_folder,
            bg="#047857",
            fg="#ffffff",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=18,
            pady=10,
            cursor="hand2",
        )
        btn_d_dec.pack(fill="x", pady=(0, 16))
        self.action_buttons.append(btn_d_dec)

        btn_build_exe = tk.Button(
            container,
            text="5. Build Double-Clickable Launcher (For App OR Encrypted .avc Script)",
            command=self._open_launcher_builder,
            bg="#7c3aed",
            fg="#ffffff",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=18,
            pady=10,
            cursor="hand2",
        )
        btn_build_exe.pack(fill="x")
        self.action_buttons.append(btn_build_exe)

    # --- Launcher / Executable Builder Dialog ---

    def _open_launcher_builder(self):
        if self.is_busy:
            messagebox.showwarning("Task In Progress", "Cancel the active task first.")
            return

        dialog = tk.Toplevel(self)
        dialog.title("Averniu Cipher - Executable Launcher Builder")
        dialog.geometry("480x250")
        dialog.configure(bg="#181b23")
        dialog.resizable(False, False)
        dialog.transient(self)
        dialog.grab_set()

        tk.Label(
            dialog,
            text="Create Double-Clickable Windows Launchers",
            font=("Segoe UI", 12, "bold"),
            fg="#f3f4f6",
            bg="#181b23",
        ).pack(anchor="w", padx=22, pady=(18, 6))

        tk.Label(
            dialog,
            text="Choose what you want to create a standalone launcher for:",
            font=("Segoe UI", 9),
            fg="#9ca3af",
            bg="#181b23",
        ).pack(anchor="w", padx=22, pady=(0, 14))

        def build_app_launcher():
            script_path = os.path.abspath(__file__)
            base_dir = os.path.dirname(script_path)
            pyw_exe = sys.executable.replace("python.exe", "pythonw.exe")
            if not os.path.exists(pyw_exe):
                pyw_exe = sys.executable

            vbs_path = os.path.join(base_dir, "Launch_Averniu_Cipher.vbs")
            bat_path = os.path.join(base_dir, "Launch_Averniu_Cipher.bat")

            with open(vbs_path, "w") as f:
                f.write('CreateObject("Wscript.Shell").Run """%s"" ""%s""", 0, False\r\n' % (pyw_exe, script_path))

            with open(bat_path, "w") as f:
                f.write('@echo off\r\nstart "" "%s" "%s"\r\n' % (pyw_exe, script_path))

            dialog.destroy()
            self.status_var.set("Created Launch_Averniu_Cipher.vbs & .bat in app folder.")
            messagebox.showinfo(
                "App Launcher Created",
                "Created two double-clickable launchers:\n- %s (No console window)\n- %s\n\nYou can right-click either one and choose 'Send to -> Desktop (create shortcut)'."
                % (vbs_path, bat_path),
            )

        def build_script_launcher():
            avc_path = filedialog.askopenfilename(
                parent=dialog,
                title="Select the Encrypted .avc Python Script",
                filetypes=[("Averniu Cipher Files", "*.avc"), ("All Files", "*.*")],
            )
            if not avc_path:
                return

            base_dir = os.path.dirname(avc_path)
            avc_name = os.path.basename(avc_path)
            stem = avc_name[:-4] if avc_name.endswith(".avc") else avc_name
            if stem.endswith(".py"):
                stem = stem[:-3]

            runner_py = os.path.join(base_dir, stem + "_runner.py")
            runner_vbs = os.path.join(base_dir, "Run_" + stem + ".vbs")

            pyw_exe = sys.executable.replace("python.exe", "pythonw.exe")
            if not os.path.exists(pyw_exe):
                pyw_exe = sys.executable

            with open(runner_py, "w") as f:
                f.write(RUNNER_STUB_TEMPLATE % avc_name)

            with open(runner_vbs, "w") as f:
                f.write('CreateObject("Wscript.Shell").Run """%s"" ""%s""", 0, False\r\n' % (pyw_exe, runner_py))

            dialog.destroy()
            self.status_var.set("Created protected launcher Run_%s.vbs" % stem)
            messagebox.showinfo(
                "Encrypted Script Launcher Created",
                "Created:\n- %s (Double-click to prompt for key & run in RAM)\n- %s (Portable runner stub)\n\nKeep %s in the same folder as those files!"
                % (runner_vbs, runner_py, avc_name),
            )

        tk.Button(
            dialog,
            text="A. Build Launcher for Averniu Cipher App (No Console Window)",
            command=build_app_launcher,
            bg="#2563eb",
            fg="#ffffff",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=14,
            pady=10,
            cursor="hand2",
        ).pack(fill="x", padx=22, pady=(0, 10))

        tk.Button(
            dialog,
            text="B. Build Self-Decrypting Launcher for an Encrypted .avc Script",
            command=build_script_launcher,
            bg="#7c3aed",
            fg="#ffffff",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=14,
            pady=10,
            cursor="hand2",
        ).pack(fill="x", padx=22)

    # --- Task Locking & Cancellation Helpers ---

    def _begin_task(self):
        """Lock all action buttons and enable the Cancel button."""
        if self.is_busy:
            messagebox.showwarning(
                "Task In Progress",
                "An encryption or decryption task is already running.\nClick 'Cancel Active Task' first before starting another operation.",
            )
            return False

        self.is_busy = True
        self.cancel_event.clear()
        self.progress["value"] = 0

        for btn in self.action_buttons:
            btn.configure(state="disabled")

        self.cancel_btn.configure(state="normal", bg="#dc2626", fg="#ffffff", cursor="hand2")
        return True

    def _end_task(self):
        """Re-enable action buttons and reset the Cancel button."""
        self.is_busy = False
        self.cancel_event.clear()

        for btn in self.action_buttons:
            btn.configure(state="normal")

        self.cancel_btn.configure(state="disabled", bg="#374151", fg="#9ca3af", cursor="arrow")

    def _cancel_task(self):
        """Signal the active background worker to stop cleanly after the current file."""
        if self.is_busy and not self.cancel_event.is_set():
            self.cancel_event.set()
            self.cancel_btn.configure(state="disabled", bg="#991b1b")
            self.status_var.set("Cancelling after current file finishes... Please wait.")

    # --- Text Handlers ---

    def _encrypt_text(self):
        if self.is_busy:
            messagebox.showwarning("Task In Progress", "Cancel the active task before encrypting text.")
            return

        raw = self.text_box.get("1.0", "end-1c")
        if not raw.strip():
            messagebox.showwarning("Empty Input", "Paste some code or text to encrypt first.")
            return

        unique_key = generate_unique_key()
        encrypted = encrypt_bytes(raw.encode("utf-8"), unique_key)

        self.text_box.delete("1.0", "end")
        self.text_box.insert("1.0", encrypted.encode("hex"))
        self.key_var.set(unique_key)
        self.status_var.set("Encrypted with Averniu Cipher! Save the Unique Key.")

    def _decrypt_text(self):
        if self.is_busy:
            messagebox.showwarning("Task In Progress", "Cancel the active task before decrypting text.")
            return

        hex_data = self.text_box.get("1.0", "end-1c").strip()
        key = self.key_var.get().strip()

        if not hex_data or not key:
            messagebox.showwarning("Missing Data", "Provide both the encrypted hex text and its matching Unique Key.")
            return

        try:
            plaintext = decrypt_bytes(hex_data.decode("hex"), key).decode("utf-8")
            self.text_box.delete("1.0", "end")
            self.text_box.insert("1.0", plaintext)
            self.status_var.set("Decryption verified and unlocked successfully.")
        except Exception as err:
            messagebox.showerror("Decryption Failed", str(err))
            self.status_var.set("Decryption blocked: Invalid key or modified ciphertext.")

    def _copy_key(self):
        key = self.key_var.get().strip()
        if key:
            self.clipboard_clear()
            self.clipboard_append(key)
            self.status_var.set("Unique Key copied to clipboard.")

    def _clear_text_tab(self):
        if self.is_busy:
            return
        self.text_box.delete("1.0", "end")
        self.key_var.set("")
        self.status_var.set("Cleared.")

    # --- Single File Handlers ---

    def _encrypt_file(self):
        if self.is_busy:
            messagebox.showwarning("Task In Progress", "Cancel the active task first.")
            return

        path = filedialog.askopenfilename(title="Choose a file to lock")
        if not path:
            return

        if not self._begin_task():
            return

        unique_key = generate_unique_key()
        vault_path = path + ".avc"
        key_path = path + ".key"

        with open(key_path, "w") as f:
            f.write(unique_key)

        def worker():
            try:
                self.after(0, self.status_var.set, "Encrypting %s..." % os.path.basename(path))
                self.after(0, self.progress.configure, {"value": 35})

                with open(path, "rb") as f:
                    data = f.read()

                if self.cancel_event.is_set():
                    if os.path.exists(key_path):
                        os.remove(key_path)
                    def cancelled():
                        self.progress["value"] = 0
                        self.status_var.set("Single-file encryption cancelled.")
                        self._end_task()
                    self.after(0, cancelled)
                    return

                encrypted = encrypt_bytes(data, unique_key)
                self.after(0, self.progress.configure, {"value": 85})

                with open(vault_path, "wb") as f:
                    f.write(encrypted)

                def done():
                    self.progress["value"] = 100
                    self.status_var.set("Locked -> %s + %s" % (os.path.basename(vault_path), os.path.basename(key_path)))
                    self._end_task()
                    messagebox.showinfo(
                        "Averniu Cipher - File Encrypted",
                        "Created:\n- %s\n- %s\n\nKeep the .key file safe - nothing else can unlock this .avc file."
                        % (vault_path, key_path),
                    )
                self.after(0, done)
            except Exception as err:
                def fail():
                    self.progress["value"] = 0
                    self._end_task()
                    messagebox.showerror("Encryption Error", str(err))
                self.after(0, fail)

        threading.Thread(target=worker).start()

    def _decrypt_file(self):
        if self.is_busy:
            messagebox.showwarning("Task In Progress", "Cancel the active task first.")
            return

        vault_path = filedialog.askopenfilename(
            title="Step 1: Select the .avc encrypted file",
            filetypes=[("Averniu Cipher Files", "*.avc"), ("All Files", "*.*")],
        )
        if not vault_path:
            return

        key_path = filedialog.askopenfilename(
            title="Step 2: Select the matching .key file",
            filetypes=[("Key Files", "*.key"), ("All Files", "*.*")],
        )
        if not key_path:
            return

        if not self._begin_task():
            return

        def worker():
            try:
                self.after(0, self.status_var.set, "Decrypting %s..." % os.path.basename(vault_path))
                self.after(0, self.progress.configure, {"value": 35})

                with open(vault_path, "rb") as f:
                    package = f.read()
                with open(key_path, "r") as f:
                    unique_key = f.read().strip()

                if self.cancel_event.is_set():
                    def cancelled():
                        self.progress["value"] = 0
                        self.status_var.set("Single-file decryption cancelled.")
                        self._end_task()
                    self.after(0, cancelled)
                    return

                restored = decrypt_bytes(package, unique_key)
                self.after(0, self.progress.configure, {"value": 85})

                out_path = vault_path[:-4] if vault_path.endswith(".avc") else vault_path + ".decrypted"
                with open(out_path, "wb") as f:
                    f.write(restored)

                def done():
                    self.progress["value"] = 100
                    self.status_var.set("Unlocked -> %s" % os.path.basename(out_path))
                    self._end_task()
                    messagebox.showinfo("Decryption Successful", "File restored to:\n%s" % out_path)
                self.after(0, done)
            except Exception as err:
                def fail():
                    self.progress["value"] = 0
                    self._end_task()
                    messagebox.showerror("Access Denied", str(err))
                    self.status_var.set("File decryption failed: Key mismatch or tampered file.")
                self.after(0, fail)

        threading.Thread(target=worker).start()

   
    def _encrypt_folder(self):
        if self.is_busy:
            messagebox.showwarning("Task In Progress", "Cancel the active task first.")
            return

        folder_path = filedialog.askdirectory(title="Select Folder to Lock with One Key")
        if not folder_path:
            return

        targets = []
        for root, _, files in os.walk(folder_path):
            for name in files:
                if not name.endswith(".avc") and not name.endswith(".key"):
                    targets.append(os.path.join(root, name))

        if not targets:
            messagebox.showinfo("Nothing to Lock", "No unlocked files were found inside that folder.")
            return

        confirm = messagebox.askyesno(
            "Confirm Folder Lock",
            "Encrypt all %d file(s) inside:\n%s\n\nOriginals will be replaced with .avc files and ONE master key will be generated. Continue?"
            % (len(targets), folder_path),
        )
        if not confirm:
            return

        if not self._begin_task():
            return

        folder_key = generate_unique_key()
        key_path = os.path.join(folder_path, "averniu_folder.key")

        # Save the .key file immediately before touching any target files
        with open(key_path, "w") as f:
            f.write(folder_key)

        def worker():
            count = 0
            errors = []
            total = len(targets)

            for idx, file_path in enumerate(targets, 1):
                if self.cancel_event.is_set():
                    break

                try:
                    pct = int((float(idx - 1) / total) * 100)
                    self.after(0, self.progress.configure, {"value": pct})
                    self.after(
                        0,
                        self.status_var.set,
                        "Encrypting (%d/%d): %s" % (idx, total, os.path.basename(file_path)),
                    )

                    with open(file_path, "rb") as f:
                        raw_data = f.read()

                    locked_data = encrypt_bytes(raw_data, folder_key)
                    with open(file_path + ".avc", "wb") as f:
                        f.write(locked_data)

                    os.remove(file_path)
                    count += 1
                except Exception as e:
                    errors.append("%s: %s" % (os.path.basename(file_path), str(e)))

            was_cancelled = self.cancel_event.is_set()

            def done():
                self.progress["value"] = int((float(count) / total) * 100)
                self._end_task()

                if was_cancelled:
                    self.status_var.set("Cancelled! Encrypted %d of %d files. Key saved at averniu_folder.key." % (count, total))
                    messagebox.showwarning(
                        "Encryption Cancelled",
                        "Stopped safely after locking %d of %d file(s).\n\nIMPORTANT: Keep %s - you still need it to unlock the %d file(s) already encrypted!"
                        % (count, total, key_path, count),
                    )
                else:
                    self.status_var.set("Folder locked (%d/%d files) -> Key saved at averniu_folder.key" % (count, total))
                    msg = "Locked %d file(s) using ONE key:\n%s\n\nMove this .key file somewhere safe!" % (count, key_path)
                    if errors:
                        msg += "\n\nSkipped %d file(s):\n- %s" % (len(errors), "\n- ".join(errors[:5]))
                    messagebox.showinfo("Folder Encrypted", msg)

            self.after(0, done)

        threading.Thread(target=worker).start()

    def _decrypt_folder(self):
        if self.is_busy:
            messagebox.showwarning("Task In Progress", "Cancel the active task first.")
            return

        folder_path = filedialog.askdirectory(title="Step 1: Select the Encrypted Folder")
        if not folder_path:
            return

        key_path = filedialog.askopenfilename(
            title="Step 2: Select the Folder's .key File",
            initialdir=folder_path,
            filetypes=[("Key Files", "*.key"), ("All Files", "*.*")],
        )
        if not key_path:
            return

        with open(key_path, "r") as f:
            folder_key = f.read().strip()

        avc_files = []
        for root, _, files in os.walk(folder_path):
            for name in files:
                if name.endswith(".avc"):
                    avc_files.append(os.path.join(root, name))

        if not avc_files:
            messagebox.showinfo("No Locked Files", "No .avc files found in that folder.")
            return

        if not self._begin_task():
            return

        def worker():
            restored_count = 0
            failed_count = 0
            total = len(avc_files)

            for idx, avc_path in enumerate(avc_files, 1):
                if self.cancel_event.is_set():
                    break

                try:
                    pct = int((float(idx - 1) / total) * 100)
                    self.after(0, self.progress.configure, {"value": pct})
                    self.after(
                        0,
                        self.status_var.set,
                        "Decrypting (%d/%d): %s" % (idx, total, os.path.basename(avc_path)),
                    )

                    with open(avc_path, "rb") as f:
                        package = f.read()

                    restored = decrypt_bytes(package, folder_key)
                    orig_path = avc_path[:-4]

                    with open(orig_path, "wb") as f:
                        f.write(restored)

                    os.remove(avc_path)
                    restored_count += 1
                except Exception:
                    failed_count += 1

            was_cancelled = self.cancel_event.is_set()

            def done():
                self.progress["value"] = int((float(restored_count + failed_count) / total) * 100)
                self._end_task()

                if was_cancelled:
                    self.status_var.set("Cancelled! Restored %d of %d files." % (restored_count, total))
                    messagebox.showwarning(
                        "Decryption Cancelled",
                        "Stopped safely after restoring %d of %d file(s).\nThe remaining .avc files are still locked and can be unlocked later with the same .key file."
                        % (restored_count, total),
                    )
                elif failed_count > 0 and restored_count == 0:
                    messagebox.showerror("Access Denied", "Wrong key! None of the files could be decrypted.")
                    self.status_var.set("Folder unlock failed: Invalid key.")
                else:
                    self.status_var.set("Folder unlocked: %d restored, %d failed." % (restored_count, failed_count))
                    messagebox.showinfo(
                        "Folder Decryption Complete",
                        "Restored: %d file(s)\nFailed: %d file(s)" % (restored_count, failed_count),
                    )

            self.after(0, done)

        threading.Thread(target=worker).start()


if __name__ == "__main__":
    app = AverniuCipherApp()
    app.mainloop()