# Enterprise Malicious Traffic Triage & Incident Report

## Executive Summary
On February 28, 2026, at approximately 19:55 UTC, a security incident occurred involving an internal corporate asset. The Security Operations Center (SOC) SIEM flagged multiple signature hits for a NetSupport Manager Remote Access Trojan (RAT) establishing outbound connections to an external malicious IP address (`45.131.214[.]85`) over TCP port 443. This report outlines the packet level triage process used to isolate the infected client asset, identify the compromised user profile, and define immediate remediation workflows.

---

## Environment Baseline
*   **LAN Segment Range:** `10.2.28.0/24`
*   **Internal Active Directory Domain:** `easyas123.tech`
*   **Domain Controller (DC):** `10.2.28.2` (`EASYAS123-DC`)
*   **Network Default Gateway:** `10.2.28.1`

---

## Investigation & Findings

### Compromised Asset & User Profile
Through dedicated packet-level forensic analysis of the network capture (`2026-02-28-traffic-analysis-exercise.pcap`), the impacted asset and corporate identity details were definitively mapped:

*   **Victim Client IP Address:** `10.2.28.88`
*   **Victim Client MAC Address:** `00:19:d1:b2:4d:ad` (Intel Corporation)
*   **Victim Host Name:** `DESKTOP-TEYQ2NR`
*   **Compromised User Account Name:** `brolf`
*   **User Full Name:** `Becka Rolf`

### Threat Vector Analysis
*   **Alert Vector:** Outbound command and control (C2) callback beacons associated with NetSupport Manager RAT executing over TCP port 443.
*   **Local Traffic Observations:** The infected host was observed actively communicating with the internal domain controller (`10.2.28.2`) performing standard Active Directory network location queries (DNS/CLDAP lookups for `easyas123.tech`) immediately surrounding the operational window of infection.

---

## Evidence Matrix

### Network Capture Analysis
The initial network discovery phase was verified by isolating local service lookups within the operational capture window using Wireshark display filters.

| Frame ID | Source IP | Destination IP | Protocol | Info Summary |
| :--- | :--- | :--- | :--- | :--- |
| **7** | `10.2.28.88` | `10.2.28.2` | DNS | Standard query `0x7c4c` SRV `_ldap._tcp...msdcs.nshome.net` |
| **9** | `10.2.28.88` | `10.2.28.2` | DNS | Standard query `0x62f5` SRV `_ldap._tcp...easyas123.tech` |
| **14** | `10.2.28.88` | `10.2.28.2` | CLDAP | `searchRequest(96) "<ROOT>" baseObject` |

### Triage Interface Capture
Below is the packet analysis interface verifying client MAC structure and directory path tracking:

![Wireshark Triage Interface](./screenshots/screenshot (253).png)

### User Account 
Below is the user account of the asset/ computer / device that has been compromised 

(./screenshots/user account.png)

### Remediation Workflow Actions
**Immediate Host Isolation: Physically or logically disconnect the endpoint asset 10.2.28.88 from the 10.2.28.0/24 network segment to halt further C2 communication     potential horizontal lateral movement.

**Account Invalidation: Revoke all active authentication tokens and enforce a mandatory Active Directory domain password reset for user brolf (Becka Rolf).

**Network Level Defenses: Block external routing to the malicious IP address 45.131.214[.]85 at the boundary perimeter firewall.

**Endpoint Eradication: Run specialized endpoint detection tools on DESKTOP-TEYQ2NR to entirely locate and eliminate unauthorized NetSupport Manager binaries and persistence mechanisms.

### Hex Stream Evidentiary Snippet (Frame 9 Naming Verification)
```text
0000  14 b3 1f 2d ce 69 00 19  d1 b2 4d ad 08 00 45 00  ...-i....M...E.
0010  00 6c 7e 6a 00 00 80 11  6f c9 0a 02 1c 58 0a 02  .l~j....o....X..
0020  1c 02 c9 11 00 35 00 52  c2 82 62 f5 01 00 00 01  .....5.R..b.....
0030  00 00 00 00 00 00 05 5f  6c 64 61 70 04 5f 74 63  ......._ldap._tc
0040  70 17 44 65 66 61 75 6c  74 2d 46 69 72 73 74 2d  p.Default-First-
0050  53 69 74 65 2d 4e 61 6d  65 06 5f 73 69 74 65 73  Site-Name._sites
0060  09 65 61 73 79 61 73 31  32 33 04 74 65 63 68 00  .easyas123.tech.
