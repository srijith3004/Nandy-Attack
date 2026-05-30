Deployment Guide — Nandy Attack
================================

This guide explains the complete Windows deployment process from build to release.

1. Prepare the project
----------------------
- Ensure your repo is up to date and all code is committed.
- Install Python 3.10+.
- Install required Python packages:

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

2. Validate the code
--------------------
Run Python syntax checks before packaging:

```powershell
python -m py_compile main.py ui_app.py
```

3. Build the Windows release package
-----------------------------------
Use the packaged helper to build standalone executables and a ZIP release package:

```powershell
cd packaging
powershell -ExecutionPolicy Bypass -File .\build_windows_release.ps1 -ReleaseVersion 1.0.0
```

This creates a ZIP file in packaging\release\, for example:
- packaging\release\nandyattack-windows-1.0.0.zip

4. Deploy on a Windows target machine
-------------------------------------
Option A: Run the UI directly
- Extract the ZIP to a folder.
- Run ui_app.exe.
- The UI will launch the application and show the dashboard.

Option B: Run the backend as a Windows service
- Extract the ZIP to a folder.
- Open Administrator PowerShell.
- Install the service using sc.exe:

```powershell
sc.exe create NandyAttackService binPath= "C:\path\to\main.exe" start= auto
sc.exe start NandyAttackService
```

- Check status:

```powershell
sc.exe query NandyAttackService
```

- Stop the service:

```powershell
sc.exe stop NandyAttackService
```

- Remove the service:

```powershell
sc.exe delete NandyAttackService
```

5. Alternate service helper
---------------------------
If you prefer a helper script, use the packaging service installer:

```powershell
cd packaging
powershell -ExecutionPolicy Bypass -File .\windows_install_service.ps1 -InstallDir "C:\ProgramData\NandyAttack"
```

This script will:
- copy main.py, ui_app.py, and ui_theme.qss to the install folder
- create a logs directory
- install the backend service using NSSM if available
- fallback to sc.exe if NSSM is missing
- create a desktop shortcut for the UI

6. Build additional Windows artifacts (optional)
------------------------------------------------
If you want an installer executable instead of a ZIP package, use NSIS:

```powershell
cd packaging
makensis.exe windows_installer.nsi
```

If NSIS is unavailable, use the release ZIP method instead.

7. Publish for free
-------------------
Use GitHub Releases for zero-cost distribution:
- Push your repository to GitHub.
- Create a new release tag.
- Upload the generated ZIP package and any artifacts.
- Share the release link with users.

8. Notes for end users
----------------------
- The release ZIP contains ui_app.exe, main.exe, ui_theme.qss, and documentation.
- Users can run ui_app.exe directly or install the backend service.
- No installer tool is required if you distribute the ZIP.

9. Troubleshooting
------------------
- If the service fails to start, check the logs folder in the install location.
- If the UI fails, verify Python dependencies and that the build artifacts exist.
- For Windows packet capture, install Npcap or run as Administrator for raw sockets.

10. Recommended flow
--------------------
1. Build the release ZIP with packaging\build_windows_release.ps1.
2. Test the ZIP locally on a clean machine.
3. Publish the ZIP to GitHub Releases.
4. Provide the download link and basic install steps.
