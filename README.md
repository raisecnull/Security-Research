# Security Research

## Collection of CVEs—results of security research I independently discovered.

### IoT Category

| CVE | Affected Product & Firmware | Endpoint | Vulnerable Parameter(s) | Vulnerability & Impact | Severity | Reference |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| [CVE-2026-105778](https://github.com/raisecnull/Tenda-AC5v3-BOF/blob/182b93042032d42a70e45c921f8cdf689a1cba63/blog.md) | Tenda AC5v3 (`02.03.01.111_multi`) | `goform/setWifi` | `wifiPwd` | Memory Corruption (RCE) | CRITICAL | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-105778) |
| [CVE-2026-145883](TENDA-AC8/setWifi-BOF.md) | Tenda AC8v2 (`02.03.01.90_multi`) | `goform/setWifi` | `wifiPwd` | Memory Corruption (RCE) | CRITICAL | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-145883) |
| [CVE-2026-150737](TENDA-AC8/setWifi-SSID-BOF.md) | Tenda AC8v2 (`02.03.01.90_multi`) | `goform/setWifi` | `wifiSSID` | Memory Corruption (RCE) | CRITICAL | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-150737) |
| [CVE-2026-158540](TENDA-AC8/setWizard-BOF.md) | Tenda AC8v2 (`02.03.01.90_multi`) | `goform/setwizard` | `wifiSSID` & `wifiPwd` | Memory Corruption (RCE) | CRITICAL | [cve.org](https://www.cve.org/CVERecord?id=CVE-2026-158540) |
