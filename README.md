# Orbit Virus Scanner

Independent GPL-2.0-only Windows x64 desktop interface for the ClamAV engine. ClamAV is a registered trademark of Cisco. This project is independent of Cisco and the ClamAV team.

## First use

Open **Engine & updates**, select **Download / update engine**, then **Update signatures**. Internet access and disk space for the engine and databases are required. In **Scan**, choose a file or folder and select **Start scan**. The activity pane reports findings and access errors. Normal scans leave scanned files in place.

The toolkit tab exposes the nine native Windows utilities, their command references and an advanced launcher. Enter one argument per line. Native tools have their own prerequisites. For example, clamdscan requires a configured clamd instance. In-app operations support cancellation. Advanced commands run independently. Orbit does not register a service, kernel driver or real-time antivirus provider.

## Build

Use the .NET 8 SDK on Windows. Run `dotnet publish Orbit.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:DebugType=None` and distribute the entire publish folder. The GUI downloads the official Windows x64 ZIP and verifies the GitHub release SHA-256 before extraction. Original engine licenses and notices remain in the downloaded folder. Upstream release source is available at https://github.com/Cisco-Talos/clamav/releases.

## Privacy

Scanning is local. Orbit has no account, analytics or telemetry. Engine downloads contact GitHub and its release hosts. Signature updates contact ClamAV infrastructure. These services receive network information such as your IP address. Advanced native commands have their own network behavior. In particular, clamsubmit can send user-selected samples to Cisco. Activity output stays in memory. The portable edition stores engines, databases and configuration under %LOCALAPPDATA%\OrbitVirusScanner. Close Orbit and its native tools before removing that directory to erase these files.
