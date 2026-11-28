# NETPHANTOM

**Advanced Android Network Security & Reconnaissance Scanner**

NETPHANTOM is an Android application for authorized, small-scope local network checks. The first release provides a TCP connect scanner for a single IPv4 address or a limited IPv4 CIDR range (/24 through /32).

## Current features

- Dark Android interface
- User-supplied IPv4 or CIDR target
- TCP connect checks for a user-selected list of ports
- Bounded scan scope: at most 256 IPv4 addresses and 32 ports per run
- Concurrent checks with connection timeouts
- Results list of TCP ports that accepted a connection
- GitHub Actions workflow to build and upload a debug APK

## Build

The GitHub Actions workflow runs on pushes to `main` and can also be started manually from **Actions → Build NETPHANTOM APK → Run workflow**.

The generated artifact is named `NETPHANTOM-debug-apk` and contains `app-debug.apk`.

For a local build, use JDK 17, Android SDK 35, and Gradle 8.9:

```bash
gradle assembleDebug
```

## Limitations

- This is an early foundation release, not a full vulnerability scanner.
- A TCP connection result only indicates that a port accepted a connection at scan time; it does not identify a vulnerability.
- A port that does not respond may be filtered, closed, or unreachable.
- Android network and Wi-Fi APIs impose platform restrictions; device discovery, router auditing, service fingerprinting, CVE matching, monitoring, and PDF/JSON reports are planned for later releases.

## Responsible use

Only scan networks and devices that you own or have explicit permission to assess. Keep scans small and rate-limited. Do not use this app to probe public or third-party systems without authorization.
