# Tenda AC8 V2 V02.03.01.90_multi Unauthenticated goform/setWizard Buffer Overflow

## Summary
- A stack-based buffer overflow vulnerability exists in the `goform/setWizard` HTTP endpoint of `Tenda AC8 V2 V02.03.01.90_multi`. The `wifiSSID` and `wifiPwd` parameter of setup wizard's `PPOE`,`DYNAMIC`, and `STATIC`  are `not length-validated` before being persisted to `NVRAM`. On subsequent `read/use` of this value, an `unsanitized copy operation overflows a fixed-size stack buffer`, overwriting the saved `return address` and allowing `full control` of the program counter (PC). Exploitation results in `complete denial of service`: the device becomes entirely `unresponsive` (`no LAN`, `no Wi-Fi`, `no response to the hardware reset button`) and `requires low-level UART/flash recovery to restore`.

- **Vulnerability class:** Stack-based Overflow
- **CWE:** CWE-121 (Stack-based Buffer Overflow), CWE-787 (Out-of-bounds Write), CWE-20 (Improper Input Validation)
- **Attack vector:** Network
- **Impact:** Denial of Service (persistent, requires hardware-level recovery); potential Remote Code Execution (PC/RA fully attacker-controlled)
- **CVSS 3.1:** AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H (CRITICAL)
- Setup wizard does not have session or cookies, droping the priviledge required by `None`.

# Affected Component
- **Endpoint:** `POST /goform/setWizard`
- **Parameter:**
   - **PPOE:** `wifiSSID` and `wifiPwd`
   - **Dynamic:** `wifiSSID` and `wifiPwd`
   - **Static:** `wifiSSID` and `wifiPwd`

# Technical Details and Evidences

## Root Cause

The `goform/setWizard` endpoint handles first-run and reconfiguration requests for all three WAN modes (PPPoE, Dynamic/DHCP, Static).Regardless of mode, the `wifiSSID` and `wifiPwd` fields submitted in the request are accepted with no server-side length validation and are persisted to NVRAM as part of the wizard's configuration commit.

The overflow itself does not occur at the moment the HTTP request is processed — it occurs on **subsequent read-back** of the stored value. When the device next loads or re-applies the WiFi configuration (on every boot, and during any process that re-reads the WiFi block from NVRAM), the stored `wifiSSID`/`wifiPwd` value is copied into a fixed-size stack buffer without a bounds check. An oversized stored value overflows this buffer, overwriting the saved return address (MIPS `$ra` / register `R31`) and, on function return, the program counter (PC).

**Persistence mechanism:** Because the oversized value is committed to NVRAM rather than only existing transiently in the HTTP request, this is not a one-shot crash. On every boot, NVRAM is reloaded, the corrupted value is read back, and the identical overflow fires again — crashing the device, forcing a reboot, and repeating indefinitely. This creates a self-sustaining crash loop that requires no further attacker input after the single initial request. Because the fault occurs during early configuration initialization, it happens before user-facing recovery paths (the physical reset-to-defaults handler, the web UI) are live, which is why those paths are ineffective and UART-level intervention is required to break the cycle, by racing the application-level CLI to issue `nvram default` before the crashing read/copy occurs on a given boot attempt.

This mechanism is identical across all three WAN modes and both the `wifiSSID` and `wifiPwd` fields within each — all six parameter/mode combinations were observed to fault at the same offset with the same register signature, consistent with a single shared handler routine processing whichever fields are present for the selected mode.


For each affected parameter below, two forms of evidence are provided:

1. **Burp Suite request/response** — showing the oversized/cyclic-pattern value submitted via `goform/setWizard` with no authentication (no session cookie, no admin password) and the server's acceptance of the request.
2. **UART console output** — captured via serial console on the device's boot-stage flash monitor, showing the resulting MIPS exception.

## Request Structure by WAN Mode

The `goform/setWizard` request body is identical in structure across all three WAN modes — only `wanType` and the mode-specific WAN fields (`wanIP`/`wanMask`/`wanGateway` for Static; `wanPPPoEUser`/`wanPPPoEPwd` for PPPoE; none for Dynamic/DHCP) differ. The `wifiSSID` and `wifiPwd` fields are present and processed identically regardless of mode. One representative request is shown per mode below; `wifiSSID` and `wifiPwd` were each independently tested as the oversized/cyclic-pattern field, with identical acceptance (`errCode:"0"`) and identical crash signature in every case (see Affected Parameters table below), so the remaining three request/response pairs are not separately embedded.

### Dynamic (DHCP) mode
![](/TENDA-AC8/img/DYNAMIC.png)

`wanType=dhcp`, oversized `wifiPwd`:

![](/TENDA-AC8/img/DYNAMIC-WIFI-PWD.png)

![](/TENDA-AC8/img/DYNAMIC-WIFI-PWD-UART.png)

![](/TENDA-AC8/img/DYNAMIC-WIFI-PWD-UART2.png)

![](/TENDA-AC8/img/cyclic-offset.png)

### Static mode
![](/TENDA-AC8/img/STATIC.png)

`wanType=static`, oversized `wifiSSID`:

![](/TENDA-AC8/img/STATIC-WIFI-SSID.png)

![](/TENDA-AC8/img/STATIC-WIFI-SSID-UART.png)

![](/TENDA-AC8/img/STATIC-WIFI-SSID-UART2.png)

![](/TENDA-AC8/img/cyclic-offset.png) 

### PPPoE mode
![](/TENDA-AC8/img/PPOE.png)
`wanType=pppoe`, oversized `wifiSSID`:

![](/TENDA-AC8/img/PPOE-WIFI-SSID.png)

![](/TENDA-AC8/img/PPOE-WIFI-SSID-UART.png)

![](/TENDA-AC8/img/PPOE-WIFI-SSID-UART2.png)

![](/TENDA-AC8/img/cyclic-offset.png)

All three requests were accepted (`HTTP/1.1 200 OK`, `{"errCode":"0"}`) with no session cookie or admin credential required (`ecos_pw` absent or empty), confirming unauthenticated reachability in every mode.

## Affected Parameters

| Mode | Parameter | Request accepted (errCode:0) | Offset | Crash register match (`epc`/`ra`/`BadVA`) | Weaponized PC/RA hijack |
|------|-----------|-------------------------------|--------|---------------------------------------------|--------------------------|
| PPPoE | `wifiSSID` | ✅ | 104 | `0x62616162` | *[confirmed / not independently tested]* |
| PPPoE | `wifiPwd` | ✅ | 104 | `0x62616162` | *[confirmed / not independently tested]* |
| Dynamic | `wifiSSID` | ✅ | 104 | `0x62616162` | *[confirmed / not independently tested]* |
| Dynamic | `wifiPwd` | ✅ | 104 | `0x62616162` | *[confirmed / not independently tested]* |
| Static | `wifiSSID` | ✅ | 104 | `0x62616162` | *[confirmed / not independently tested]* |
| Static | `wifiPwd` | ✅ | 104 | `0x62616162` | *[confirmed / not independently tested]* |

All six combinations were independently submitted and independently confirmed to crash at the identical offset with the identical register signature, consistent with a single shared handler/buffer layout processing whichever fields are present for the selected mode (see Root Cause).

## Impact

- **Denial of Service (persistent):** A single unauthenticated request permanently converts the device into a self-sustaining boot loop. Each boot reloads the corrupted NVRAM value, re-triggers the overflow, and crashes again — no further attacker interaction is required after the initial request.
- **Recovery requires hardware-level intervention:** Normal recovery paths (web UI, physical reset button, standard TFTP recovery mode) are unavailable, as the fault occurs during early configuration initialization before these handlers are live. Recovery requires UART console access to race the application-level CLI and issue `nvram default` before the crashing read/copy occurs on a given boot attempt.
- **Potential for Remote Code Execution:** PC and RA were demonstrated to be fully and precisely attacker-controlled (see weaponized hijack evidence for [parameter]). An attacker with a valid, mapped, useful target address (e.g., a ROP gadget) could redirect execution to attacker-chosen code rather than an invalid marker address.
- **Privileged execution context:** The firmware is a single-address-space eCos RTOS with no user/kernel privilege separation between threads — the crashing thread runs at the same privilege level as networking, HTTP handling, and all other system services. Any code execution achieved via this primitive is inherently full-system, unrestricted-privilege execution.

## Reproduction Steps

1. Identify the target device's management IP (default `192.168.0.1`) in its default, unconfigured state (setup wizard active, no admin password set).
2. Submit a `POST /goform/setWizard` request for the desired WAN mode (PPPoE, Dynamic, or Static), with a 104+ byte cyclic pattern in `wifiSSID` and/or `wifiPwd`, all other required fields populated with valid values for that mode.
3. Observe the request is accepted with no authentication and no length validation.
4. Monitor the device's UART console; observe the exception dump with `epc`/`ra`/`BadVA` matching the cyclic pattern offset (104).
5. Observe the device reboot and re-fault on subsequent boots as NVRAM is reloaded, confirming the persistent loop.

## Recovery Procedure (tested)

- The AC8 V2 bootloader's `ERASESECTOR` and `FLW` commands are non-functional — both silently accept commands but make no change to flash content (confirmed via CMP before/after comparison across multiple attempts, including direct zero-byte overwrites, which must succeed on NOR flash physics if the command were actually executing). This rules out any purely bootloader-based recovery path.
- Recovery is instead achieved by racing the application-level CLI, which initializes in the main thread concurrently with the crashing thread. By racing the CLI during the boot window before the crashing thread faults, it is possible to issue `nvram default` and restore the device to a bootable state before the corrupted configuration is reloaded.

## Suggested Remediation
- Replace the device.
- Enforce strict length validation on `wifiSSID` and `wifiPwd` (across all `goform/setWizard` WAN modes) server-side before accepting or persisting to NVRAM, rejecting any value exceeding the destination buffer's safe capacity.
- Replace unbounded copy operations (e.g. `strcpy`/`sprintf`-class calls) with bounded equivalents (`strncpy`/`snprintf`) sized to the destination buffer.
- Validate stored NVRAM values for length/sanity on read-back at boot, independent of what validation (if any) was applied at write time, so a corrupted or crafted NVRAM entry cannot re-trigger the fault on every subsequent boot.
- Require an admin password to be set before the device exits first-run setup, and gate `goform/setWizard` behind it thereafter, closing the `PR:N` exposure.
- Enable stack protection mechanisms (stack canaries / ASLR / NX) in the firmware build if not already present, to reduce exploitability even where input validation gaps exist.
