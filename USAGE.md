# CTF Recon System -- Nutzung

## Voraussetzungen

- **Kali Linux 2025** (empfohlen)
- Python 3.12+
- System-Tools: `nmap`, `gobuster`, `smbclient`, `smbmap`, `whatweb`, `nikto`, `crackmapexec`, `ldapsearch`
- Optional: `autorecon`, `impacket`, `bloodhound-python`, `hashcat`/`john`

Keine externen Python-Pakete noetig -- das System nutzt nur die Stdlib und wrapped Kali-System-Tools.

## Target-IP setzen

Zuerst die Ziel-IP als Environment-Variable setzen, damit sie in allen Commands wiederverwendet werden kann:

```bash
export IP=10.10.10.x
```

## Vollstaendiger Recon (alle Phasen)

```bash
# Mit AutoRecon + ctf_recon (empfohlen)
sudo -E python recon_system.py -t $IP

# Ohne AutoRecon (nur ctf_recon Module)
sudo -E python recon_system.py -t $IP --skip-autorecon

# Batch-Modus (keine Rueckfragen)
sudo -E python recon_system.py -t $IP --batch

# Alternativ: nur main.py (ohne AutoRecon-Integration)
sudo -E python main.py -t $IP
```

## Einzelne Module

### Port-Scan / Initial Recon

```bash
sudo -E python recon_system.py -t $IP -m initial

# Mit UDP-Scan
sudo -E python recon_system.py -t $IP -m initial --udp
```

### Linux-Enumeration

```bash
sudo -E python recon_system.py -t $IP -m linux
```

### Windows-Enumeration

```bash
sudo -E python recon_system.py -t $IP -m windows
```

### Web-Recon

```bash
# Auto-Detect Port (80, 443, 8080, ...)
sudo -E python recon_system.py -t $IP -m web

# Bestimmter Port
sudo -E python recon_system.py -t $IP -m web -p 8080

# Mit Burp-Proxy
sudo -E python recon_system.py -t $IP -m web --proxy http://127.0.0.1:8080
```

### Post-Exploitation

```bash
# Mit SSH-Key
sudo -E python recon_system.py -t $IP -m post_exploit -u root --ssh-key ~/.ssh/id_rsa

# Mit Passwort
sudo -E python recon_system.py -t $IP -m post_exploit -u admin --password 'P@ssw0rd'

# Mit WinRM
sudo -E python recon_system.py -t $IP -m post_exploit -u administrator --password 'P@ss' --shell-type winrm
```

### Report generieren

```bash
# HTML + Markdown + PDF
sudo -E python recon_system.py --resume ${IP//./_} -m report

# Ohne PDF
sudo -E python recon_system.py --resume ${IP//./_} -m report --no-pdf
```

## Session fortsetzen

Sessions werden automatisch unter `results/<target>/session.json` gespeichert.

```bash
# Session wieder aufnehmen (Dots werden zu Underscores: 10.10.10.x -> 10_10_10_x)
sudo -E python recon_system.py --resume ${IP//./_}

# Oder manuell
sudo -E python recon_system.py --resume 10_10_10_x
```

## Optionen-Uebersicht

| Flag | Beschreibung |
|---|---|
| `-t, --target` | Ziel-IP oder Hostname |
| `-m, --module` | `initial`, `linux`, `windows`, `web`, `post_exploit`, `report`, `all` |
| `-p, --port` | Port fuer Web-Recon |
| `-d, --domain` | Domain-Name (fuer AD) |
| `-u, --user` | Username |
| `--password` | Passwort |
| `--batch` | Nicht-interaktiver Modus |
| `--udp` | UDP-Scan einschliessen |
| `--proxy` | HTTP-Proxy (z.B. Burp) |
| `--skip-autorecon` | AutoRecon ueberspringen |
| `--ssh-key` | SSH-Key fuer Post-Exploitation |
| `--shell-type` | `ssh` oder `winrm` (Standard: auto-detect) |
| `--no-pdf` | Kein PDF generieren |
| `-v, --verbose` | Ausfuehrliche Ausgabe |
| `-o, --output` | Output-Verzeichnis (Standard: `results/`) |

## Workflow (recon_system.py)

1. **Phase 1 -- Scanning:** AutoRecon (89 Plugins, parallel) oder InitialRecon (nmap)
2. **Phase 2 -- Parsing:** Findings aus AutoRecon-Outputs extrahieren
3. **Phase 3 -- Deep Enumeration:** OS-spezifische Module (Linux/Windows/Web)
4. **Phase 4 -- Post-Exploitation:** Automatisch bei validen Credentials
5. **Phase 5 -- Reporting:** Markdown + HTML + PDF

## Output-Struktur

```
results/
  10_10_10_x/
    session.json      # Session-State (Ports, Findings, Credentials)
    nmap/             # Nmap-Scan-Ergebnisse
    web/              # Web-Recon-Ergebnisse
    loot/             # Gesammelte Dateien / Credentials
    autorecon/        # AutoRecon-Output (falls genutzt)
    report/           # Generierte Reports
```
