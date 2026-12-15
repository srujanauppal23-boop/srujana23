# Wi-Fi Threat Monitor

A Windows Streamlit application for viewing nearby Wi-Fi access points,
tracking trusted networks, reviewing risk indicators, and demonstrating
software-only Evil Twin detection. Simulation entries are not broadcast as
wireless networks.

## What you need

- Windows 10 or 11.
- Python 3.11 or newer, installed from [python.org](https://www.python.org/downloads/windows/).
  Keep the Python Launcher (`py`) enabled during installation.
- A working Wi-Fi adapter and its Windows driver. The scanner asks Windows
  `netsh` for nearby networks; it does not select or assume a specific adapter.

## Install and run

1. Extract the project folder somewhere you can write to, such as Documents.
2. Open that folder in File Explorer.
3. Click the address bar, type `powershell`, and press Enter. This opens
   PowerShell in the project folder.
4. Check that Python is available:

   ```powershell
   py --version
   ```

5. Install the project dependencies:

   ```powershell
   py -m pip install -r requirements.txt
   ```

6. Start the dashboard:

   ```powershell
   py -m streamlit run dashboard.py
   ```

7. Streamlit prints a local URL, usually `http://localhost:8501`, and may open
   it in your browser. To stop the app, return to PowerShell and press
   **Ctrl+C**.

If `py` is not recognized, reinstall Python from python.org and enable the
Python Launcher option. If Wi-Fi scanning fails, make sure the adapter is
enabled, its driver is installed, and the Windows WLAN AutoConfig service is
running.

## Dependencies

`requirements.txt` installs the application's third-party Python packages:

- **Streamlit** — dashboard and interactive controls.
- **Pandas** — scan-history tables and data processing.
- **Altair** — dashboard charts.
- **winotify** — Windows desktop toast notifications.

The scanner also uses Windows' built-in `netsh` command and Python's standard
library; no separate Wi-Fi scanning package is needed. Windows notification
settings may prevent toast messages from appearing.

## Your data and privacy

- `scan_history.csv` is created beside `wifi_scanner.py`.
- `trusted_networks.json` is created beside `whitelist.py` when networks are
  added to the trusted list.
- These files are local to each extracted project copy. A clean copy starts
  with its own empty history and trusted list.
- Do not include either data file when sharing the project. They are already
  excluded by `.gitignore`; they are not required to run the application.

The scanner reads nearby network details through Windows. It does not create
or broadcast an access point, connect or disconnect devices, intercept traffic,
or collect credentials. Simulation data is for demonstration only.

Automatic periodic monitoring and desktop notifications run while the
dashboard session is open; they are not a background Windows service.
