# CTF Recon System

Semi-automated reconnaissance toolkit for CTF and OSCP environments.
Wraps standard Kali Linux 2025 tools behind a session-aware pipeline that tracks ports, credentials, findings, and generates reports — all with zero external Python dependencies.

## Quick Start

```bash
# Full interactive recon against a target
sudo python3 recon_system.py -t 10.10.10.x

# Batch mode (no prompts), skip AutoRecon
sudo python3 main.py -t 10.10.10.x --batch

# Single module
sudo python3 main.py -t 10.10.10.x -m web -p 8080

# Resume a previous session
sudo python3 recon_system.py --resume 10_10_10_x -m report

# Parallel enumeration (experimental)
sudo python3 recon_system.py -t 10.10.10.x --batch --parallel
```

## Architecture

```
recon_system.py        Unified entry point (AutoRecon + ctf_recon)
main.py                Standalone entry point (ctf_recon only)

ctf_recon/
  base.py              ReconModule ABC + plugin registry
  config.py            Config, RuntimeContext, tool paths, wordlists
  utils.py             Console, ReconSession, PortInfo, Finding, Credential
  initial_recon.py     Port scanning (nmap quick/full/UDP)
  linux_recon.py       SSH, FTP, NFS, Redis, MongoDB enumeration
  windows_recon.py     SMB, RPC, WinRM, MSSQL, RDP enumeration
  web_recon.py         HTTP headers, WhatWeb, Gobuster, CMS detection
  ad_recon.py          Kerberos, LDAP, AS-REP Roasting, BloodHound
  services_recon.py    SNMP, Java RMI, Docker API, Elasticsearch, API discovery
  post_exploit.py      Remote enum via SSH/WinRM (privesc checks, loot)
  report_gen.py        Markdown + HTML + PDF report generation
  autorecon_adapter.py AutoRecon subprocess wrapper with result parsing
  findings_extractor.py  Parses tool outputs into structured findings
```

## Modules

| Module | Key | Description |
|--------|-----|-------------|
| Initial Recon | `initial` | nmap quick scan, full TCP, optional UDP |
| Linux Recon | `linux` | SSH, FTP, NFS, SNMP, Redis, MongoDB |
| Windows Recon | `windows` | SMB shares/users, RPC, WinRM, MSSQL, RDP |
| Web Recon | `web` | Headers, tech fingerprint, dir brute, CMS |
| AD Recon | `ad` | Kerbrute, LDAP, AS-REP, Kerberoast, BloodHound |
| Services Recon | `services` | SNMP, Java RMI, Docker API, Elasticsearch, Swagger/GraphQL |
| Post Exploit | `post_exploit` | Remote enum via SSH or WinRM |
| Report | `report` | Markdown, HTML (dark theme), optional PDF |

## Session Model

Every run creates a `session.json` in the target directory that persists:

- **Ports** — port, protocol, service, version
- **Credentials** — username, password/hash, source, validity
- **Findings** — categorized with severity (info/low/medium/high/critical)
- **Notes** — timestamped timeline
- **Next Steps** — auto-generated recommendations

Sessions support resume (`--resume`), atomic saves with backup (`session.json.bak`), and thread-safe mutations for parallel execution.

## Entry Points

### `recon_system.py` (recommended)

Full pipeline: AutoRecon scanning → findings extraction → deep enumeration → post-exploitation → report.

```bash
sudo python3 recon_system.py -t 10.10.10.x
sudo python3 recon_system.py -t 10.10.10.x --skip-autorecon
sudo python3 recon_system.py -t 10.10.10.x --batch --autorecon-timeout 1800
```

### `main.py`

Standalone ctf_recon without AutoRecon integration. Same module set.

```bash
sudo python3 main.py -t 10.10.10.x -m initial
sudo python3 main.py -t 10.10.10.x -m ad -d corp.local
sudo python3 main.py --resume 10_10_10_x -m post_exploit -u admin --password 'P@ss' --ssh-key ~/.ssh/id_rsa
```

## CLI Flags

| Flag | Description |
|------|-------------|
| `-t`, `--target` | Target IP or hostname |
| `-m`, `--module` | Module to run (default: `all`) |
| `-p`, `--port` | Specific port for web recon |
| `-d`, `--domain` | Domain for AD recon |
| `-u`, `--user` | Username for authenticated enum |
| `--password` | Password for authenticated enum |
| `-o`, `--output` | Output directory (default: `results`) |
| `--batch` | Non-interactive mode |
| `--resume` | Resume previous session by target dir name |
| `--udp` | Include UDP scan |
| `--parallel` | Run enumeration modules concurrently |
| `--report` | Generate HTML report after recon |
| `-v`, `--verbose` | Verbose output |
| `--proxy` | HTTP proxy (e.g. `http://127.0.0.1:8080`) |
| `--ssh-key` | SSH private key for post-exploit |
| `--shell-type` | Force `ssh` or `winrm` for post-exploit |

`recon_system.py` additional flags:

| Flag | Description |
|------|-------------|
| `--skip-autorecon` | Skip AutoRecon, use only ctf_recon scanning |
| `--autorecon-timeout` | AutoRecon timeout in seconds (default: 3600) |
| `--autorecon-args` | Extra arguments passed to AutoRecon |
| `--max-scans` | Max concurrent AutoRecon scans (default: 50) |
| `--no-pdf` | Skip PDF generation |

## Plugin Registry

Modules are auto-discovered at runtime. The registry maps names to classes:

```python
from ctf_recon.base import get_module_class, discover_modules

# Look up by name, shorthand, or OUTPUT_SUBDIR
cls = get_module_class("linux")      # LinuxRecon
cls = get_module_class("services")   # ServicesRecon
cls = get_module_class("nmap")       # InitialRecon (by OUTPUT_SUBDIR)

# List all registered modules
for key, cls in discover_modules().items():
    print(f"{key} -> {cls.__name__}")
```

## Output Structure

```
results/
  10_10_10_x/
    session.json            Session state
    session.json.bak        Backup before last save
    nmap/
      quick.xml/.nmap/.gnmap
      alltcp.xml
      targeted.xml
    web/
      headers_80.txt
      whatweb_80.json
      gobuster_80.txt
    linux/  | windows/  | ad/
      ...service-specific outputs...
    services/
      snmp_walk.txt
      docker_*.txt
      elasticsearch_*.txt
    post_exploit/
      ...remote enum outputs...
    report/
      report.md
      report.html
      report.pdf
    autorecon/
      ...AutoRecon outputs...
```

## Requirements

**Python**: 3.12+ (stdlib only, no pip packages)

**System tools** (pre-installed on Kali 2025):

| Category | Tools |
|----------|-------|
| Core | nmap, curl |
| Web | gobuster, whatweb, nikto, wpscan |
| SMB | smbclient, smbmap, enum4linux-ng, crackmapexec |
| AD | ldapsearch, kerbrute, rpcclient |
| SNMP | snmpwalk, snmp-check, onesixtyone |
| Impacket | GetNPUsers, GetUserSPNs, secretsdump, psexec |
| Optional | autorecon (`pipx install autorecon`), hashcat, john |

Missing tools are detected at runtime with warnings — the scan continues with available tools.

## Writing Custom Modules

Inherit from `ReconModule`:

```python
from ctf_recon.base import ReconModule
from ctf_recon.config import Config
from ctf_recon.utils import ReconSession, Console, Finding, run_command

class MyCustomRecon(ReconModule):
    MODULE_NAME = "Custom Recon"
    REQUIRED_TOOLS = ["mytool"]
    OUTPUT_SUBDIR = "custom"

    def run(self) -> ReconSession:
        Console.header(f"Custom Recon: {self.target}")

        rc, out, err = run_command(["mytool", self.target], timeout=60)
        if rc == 0:
            self.session.add_finding(Finding(
                category="custom",
                title="Something interesting",
                description=out[:200],
                severity="medium",
            ))

        self.summarize()
        self.session.save()
        return self.session
```

Place the file in `ctf_recon/` and the plugin registry picks it up automatically.
