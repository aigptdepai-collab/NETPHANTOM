# NETPHANTOM

**Advanced Android Network Security & Reconnaissance Scanner**

NETPHANTOM is an Android utility for authorized checks on private IPv4 networks.

## Current v0.2.0 features

- Dark Android interface
- Local Wi-Fi IPv4, gateway and netmask display (where Android exposes DHCP details)
- Private IPv4 targets only; CIDR limited to /24 through /32
- TCP connect scanner with a user-selected list of up to 32 ports
- Basic service-name hints based on port numbers (not protocol/banner verification)
- Heuristic risk notes for selected commonly exposed ports
- Local device discovery by probing a small set of common TCP ports
- JSON export through Android's document picker
- GitHub Actions workflow for building a debug APK

## Build

Pushes to `main` trigger the workflow in **Actions → Build NETPHANTOM APK**. It can also be started manually. The workflow uploads an artifact named `NETPHANTOM-debug-apk` containing `app-debug.apk`.

Build requirements: JDK 17, Android SDK platform 35, build tools 35.0.0, Gradle 8.9.

## Important limitations

- Device discovery only identifies hosts that respond on the selected probe ports. A silent host may still be online.
- Port labels are guesses from port numbers; the app does not yet perform reliable service fingerprinting or version detection.
- Risk labels are heuristics, not confirmed vulnerabilities or CVE matches.
- This release does not perform operating-system fingerprinting, packet capture, router configuration auditing, continuous background monitoring, or PDF reporting.
- Android and Wi-Fi vendor restrictions can limit the network details available to apps.

## Responsible use

Only scan private networks and devices that you own or have explicit permission to assess. Do not scan public or third-party systems without authorization.
