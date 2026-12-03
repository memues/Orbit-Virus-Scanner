# Orbit Virus Scanner

Independent GPL-2.0-only Windows x64 desktop interface for ClamAV, YARA and KicomAV. ClamAV is a registered trademark of Cisco. This project is independent of Cisco and the ClamAV team.

## Editions

| | GitHub release (Administrator) | Microsoft Store |
|---|---|---|
| Runs as | Administrator (UAC prompt on every start) | Your Windows account, never asks for elevation |
| Entire PC scan | All local drives, including Windows system folders and other users' profiles | All files your account can open; protected items are skipped and counted |
| Engines, signatures, quarantine | `%ProgramData%\OrbitVirusScanner`, writable only by Administrators and SYSTEM | `%LOCALAPPDATA%\OrbitVirusScanner` |

The administrator edition keeps every executable it launches in a folder that standard users cannot modify. If that folder already exists but was not created by an administrator (or is a link), Orbit moves it aside and starts clean, so a user-level program cannot plant a replacement engine and gain administrator rights. Files that Windows keeps locked, such as `pagefile.sys`, are skipped and counted in both editions.

## First use

Open the **ClamAV** tab, select **Download / update engine**, then **Update signatures**. Internet access and disk space for the engine and databases are required. In the same tab, choose a file or folder and select **Start scan**, or select **Scan entire PC** to scan every local fixed drive. Entire PC scans run with your Windows account and never ask for administrator approval. Items that only an administrator or another user can open are skipped and counted in the summary. The **Entire PC** target also works on the YARA and KicomAV tabs. Each engine tab keeps its own target and shows its own progress (percentage, files checked, current file and estimated time left) with its own **Cancel** button. ClamAV, YARA and KicomAV scans can run at the same time, and you can keep switching tabs while they run. Cancelling a scan keeps every detection found before it stopped. Detections from all three engines are listed on the **Findings** tab, where you can quarantine them (moved into an encoded per-user vault so they cannot run), restore them, delete them permanently or open their location. Scans themselves never change files. Files that only an administrator can change are reported and left untouched.

The YARA tab installs the verified 4.6.0 Windows distribution, compiles trusted rules and reports matches. The KicomAV tab installs KicomAV 0.41 and its client and daemon via a private CPython 3.13.17 runtime. Orbit points KicomAV at its own signature folder, so KicomAV signature updates work without a manual .env file. Runtime and wheel downloads are SHA-256 checked. A fresh KicomAV installation ships with a small built-in signature set. Use its update action for additional definitions. Each engine tab has a collapsed **command-line tools (advanced)** section with that engine's utilities, their command references and a launcher: ClamAV lists clamconf, sigtool, clamd, clamdscan, clamdtop, clambc and clamsubmit (clamscan and freshclam are covered by the scan and update buttons), YARA lists yara64 and yarac64, and KicomAV lists k2, k2c and k2d. Enter one argument per line. Native tools have their own prerequisites. For example, clamdscan requires a configured clamd instance. In-app operations support cancellation. Advanced commands run independently. Orbit does not register a service, kernel driver or real-time antivirus provider.

## Build

Use the .NET 8 SDK on Windows. Run `dotnet publish Orbit.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:DebugType=None` and distribute the entire publish folder. Add `-p:Elevated=true` to build the administrator edition (it embeds `app.elevated.manifest`, which requests `requireAdministrator`). The GUI downloads the official Windows x64 ZIP and verifies the GitHub release SHA-256 before extraction. Original engine licenses and notices remain in the downloaded folder. Upstream release source is available at https://github.com/Cisco-Talos/clamav/releases.

## Privacy

Scanning is local. Orbit has no account, analytics or telemetry. Engine downloads contact GitHub and its release hosts. YARA downloads contact GitHub. KicomAV setup contacts NuGet and PyPI, and signature updates contact the engine provider. ClamAV signature updates contact ClamAV infrastructure. These services receive network information such as your IP address. Advanced native commands have their own network behavior. In particular, clamsubmit can send user-selected samples to Cisco. Activity output stays in memory. The portable edition stores engines, databases, quarantined files and configuration under %LOCALAPPDATA%\OrbitVirusScanner. Close Orbit and its native tools before removing that directory to erase these files.
