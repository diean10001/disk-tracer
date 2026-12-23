# Tracer

**A lightweight, native Windows disk space & folder timeline monitor with built-in cache cleanup.**

English | [简体中文](README.zh-CN.md)

[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%2F%2011-111827?style=flat-square)](#)
[![Built with Rust](https://img.shields.io/badge/built%20with-Rust-111827?style=flat-square)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-111827?style=flat-square)](LICENSE)

Tracer answers the three questions static disk scanners leave out:
1. **How full is each drive right now, and how much changed this session?**
2. **How large is every folder — and when was it created or last added to (24h / 7d / 30d growth)?**
3. **Which cache and temporary files inside a chosen folder can be cleaned into the Recycle Bin right now?**

![Tracer Screenshot](docs/screenshot.png)

---

## Key Features

- **Pure Native Single Executable (~4.4 MB)**: No browser, no WebView, no Electron, no runtime installer, no console window, and **zero open network ports**.
- **Disk-Friendly by Design**:
  - **User-mode only**: Zero kernel drivers (no Ring-0 hooks, no anti-cheat-style background thrashing).
  - **Zero background disk writes**: All live activity, timelines, and scan trees stay in bounded RAM (`0 B written`).
  - **Event-driven live activity**: Uses native Win32 `ReadDirectoryChangesW` with storm throttling — **zero disk reads while idle**, per-drive Watch toggles, and a 1-click **Pause** button.
  - **Background low-I/O scans**: Never auto-scans on startup. Manual scans run with Windows `THREAD_MODE_BACKGROUND_BEGIN` low I/O priority and read directory entry metadata (`WIN32_FIND_DATAW`) without opening files or triggering cloud-file hydration.
- **Zero-Typing Folder Selection**:
  - Click **Scan** on any drive card, **Choose Folder** (native Windows folder dialog), **Quick Paths** (Desktop, Downloads, Documents, AppData), or simply **drag & drop** any folder onto the window.
- **Size + Addition Time Views**:
  - Inspect folder size, percentage share, folder creation timestamp, latest added file timestamp, and 24h / 7d growth.
  - Switch between hierarchical **Browse** and flat **Added 24h / Added 7d / Newest** discovery views.
- **Targeted Cache Cleanup**:
  - Click **Clean Cache** on the toolbar or any folder row to preview cleanable cache folders, temp/log leftovers, and optional rebuildable build outputs (`node_modules`, Rust `target` — unchecked by default).
  - Moves cleaned items to the **Windows Recycle Bin** by default (recoverable), with an optional permanent-delete toggle.
- **Instant Language Switch**: Starts in English by default with a 1-click **中文 / EN** toggle in the top bar.

---

## Quick Start

1. Download `Tracer-v0.1.0-windows-x64.zip` from the [Releases](../../releases) page.
2. Extract and double-click `tracer.exe`.

### Optional CLI Flags

```powershell
# Launch in Chinese
.\tracer.exe --lang zh

# Launch and immediately scan a specific folder
.\tracer.exe --scan "C:\Users"
```

---

## Build from Source

Requires Rust (1.85+ / edition 2024) on Windows x64:

```powershell
git clone https://github.com/<your-username>/tracer.git
cd tracer
cargo build --release
```

The standalone executable will be built at `target\release\tracer.exe`.

---

## License

Released under the [MIT License](LICENSE).
