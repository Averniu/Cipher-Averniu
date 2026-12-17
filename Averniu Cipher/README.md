# Averniu Cipher

**Averniu Cipher** is a lightweight, zero-dependency desktop encryption vault and launcher builder written in Python 2.7 (`Tkinter`). It locks text snippets, individual files, and entire directory trees using 256-bit randomly generated keys, HMAC-SHA256 tamper verification, and key-seeded block permutation.

---

## Features

- **Text & Code Locker:** Encrypts raw text or source code into hex payloads with an auto-generated 256-bit key.
- **Single-File Vault (`.avc` + `.key`):** Locks individual files with a unique key file saved immediately before processing begins.
- **Whole-Folder Locker:** Recursively encrypts every file and subfolder inside a directory using **one shared master key** (`averniu_folder.key`) while still assigning each file its own unique 16-byte random salt.
- **Non-Blocking UI & Safe Cancellation:** Runs all file and folder operations on background worker threads with a live progress bar (`ttk.Progressbar`). An active task locks other actions and can be safely cancelled between files without leaving corrupted payloads.
- **Windows Launcher Builder:**
  - **App Launcher (`Launch_Averniu_Cipher.vbs` / `.bat`):** Launches the GUI silently without a console window.
  - **Keyless Script Runner (`Run_<script>.vbs` + `<script>_runner.py`):** Binds an XOR-masked key into a standalone runner stub so an encrypted `.avc` Python script can be double-clicked and executed directly in RAM without prompting for a `.key` file.

---

## Requirements

- **OS:** Windows (tested on Windows 10/11)
- **Python:** Python 2.7 (`C:\Python27\python.exe` / `py -2`)
- **Dependencies:** Standard library only (`Tkinter`, `ttk`, `hashlib`, `hmac`, `threading`, `struct`, `random`) — no external `pip` packages required.

---

## Installation

### Option 1: Install Directly via `pip` from GitHub (Recommended)
Install the package and register the `averniu-cipher` command in one step (replace `<your-username>/<your-repo>` with your repository path):

```powershell
pip install git+[https://github.com/](https://github.com/)<Averniu>/<Cipher-Averniu>.git