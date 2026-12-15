# Security Policy

This toolkit is run with administrator rights on machines that may already be compromised. `system_check.ps1` and the CAPE scanner only read; `fix.ps1` kills processes, deletes services, registry keys and files, changes the hosts file and adds firewall rules. A flaw can damage a clean system, leave an infection behind, or be abused by someone else, so please report problems with the toolkit itself privately.

## Supported versions

| Version | Supported |
| --- | --- |
| Latest release (v2.5.1) | Yes |
| `main` branch | Yes (fixes land here first) |
| v2.5.0 and older | No. Please upgrade and re-test before reporting |
| Forks and modified copies | No |

## What this policy covers

This policy is for security flaws **in this toolkit**, for example:

- `fix.ps1` removing, stopping or blocking legitimate software (including a legitimate ScreenConnect or SimpleHelp install that the whitelist should protect)
- A detection or removal step that can be fooled into running attacker-controlled code, deleting arbitrary paths, or writing to the wrong file
- `system_check.ps1` or `CAPE/Invoke-CapeHostScan.ps1` changing anything on the system, despite being read-only
- Unsafe handling of the hosts file or firewall rules
- Reports or logs exposing credentials or more data than needed
- A wrong hash, path or indicator in `indicators.md` or `CAPE/indicator_pack.json` that causes a missed infection or a false positive

## What this policy does not cover

- **New indicators for the campaign** (hashes, C2 relays, paths, registry keys). Those are welcome as Issues or pull requests: see [CONTRIBUTE.md](https://github.com/Pnwcomputers/JWrapper-ScreenConnect-RAT-Remediation-Toolkit/blob/main/CONTRIBUTE.md).
- **Help with an active infection.** This is not an incident response line. If you think a machine is compromised, disconnect it from the network and contact your IT provider or incident responder.
- Vulnerabilities in ConnectWise ScreenConnect, SimpleHelp or JWrapper themselves. Please report those to their vendors.

## How to report

Email **pnwcomputers@pm.me** with the subject `Security: JWrapper-ScreenConnect Toolkit - <short summary>`.

Please do not open a public issue for a flaw that could be used against people running the toolkit until it has been fixed.

The toolkit is maintained by one person at Pacific Northwest Computers. Reports are read and handled as quickly as possible, but there is no guaranteed response time.

### What to include

- Toolkit version or commit, and which script
- Windows version and PowerShell version
- What happened, what you expected, and steps to reproduce on a test VM
- The relevant part of the report or log, with hostnames, usernames and customer details removed

**Do not send malware binaries, archives of samples, or live C2 addresses in clickable form.** Send SHA-256 hashes and defanged indicators only, as described in [CONTRIBUTE.md](https://github.com/Pnwcomputers/JWrapper-ScreenConnect-RAT-Remediation-Toolkit/blob/main/CONTRIBUTE.md).

## Disclosure

Please give a reasonable chance to release a fix before sharing details publicly. Reporters are credited in the release notes unless they prefer not to be.
