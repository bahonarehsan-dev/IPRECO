<p align="center">
  <img src="assets/ipreco.png" alt="IPRECO - Passive Recon Tool" width="600">
</p>

# IPRECO

Modular CLI for WHOIS, Shodan, and Censys lookups on one or more IPv4 addresses. Install with `pip install .`; then run `ipreco` or `ip-reco` from any directory.

## Install

```bash
cd /path/to/IPRECO
pip install .
```

After install, **`ipreco`** and **`ip-reco`** are on your PATH:

```bash
ipreco 8.8.8.8
ipreco -f ips.txt
ipreco --shodan-key YOUR_KEY 1.1.1.1
```

Run from source without installing:

```bash
cd /path/to/IPRECO
python3 -m ipreco.cli 8.8.8.8
```

## Module layout

- `ipreco/`
  - `banner.py` — ASCII banner (IPRECO)
  - `env_config.py` — Load/save API keys in `~/.ipreco/.env`
  - `utils.py` — IP validation and list normalization
  - `whois_lookup.py` — WHOIS (system whois)
  - `shodan_lookup.py` — Shodan (API or free InternetDB)
  - `censys_lookup.py` — Censys (Platform API v3 with token, or legacy id/secret)
  - `output.py` — Output formatting and per-IP orchestration (merge logic)
  - `cli.py` — CLI entry point

## Options

| Option | Description |
|--------|-------------|
| `ip ...` | One or more IP addresses |
| `-f`, `--file FILE` | Read IP list from file (one per line) |
| `-o`, `--output FILE` | Write JSON results to FILE |
| `--json` | Print JSON to stdout |
| `--whois` | Include WHOIS lookup (off by default) |
| `--merge` | Merge Shodan and Censys ports into one [Open ports] section per IP |
| `-m`, `--merge-file FILE` | Read ipreco JSON from FILE, merge ports per IP, write to `-o` or stdout |
| `-v`, `--verbose` | Verbose (e.g. CVEs from Shodan) |
| `--no-banner` | Do not show ASCII banner |
| `--shodan-key KEY` | Shodan API key (or use `--insert-shodan` to save to .env) |
| `--censys-token TOKEN` | Censys API token / PAT (or use `--insert-censys` to save to .env) |
| `--censys-id`, `--censys-secret` | Legacy Censys API ID/secret (prefer token) |
| `--insert-shodan` | Prompt and save Shodan API key to ~/.ipreco/.env |
| `--insert-censys` | Prompt and save Censys API token to ~/.ipreco/.env |

## Example commands

```bash
# Single IP (with banner)
ipreco 8.8.8.8

# No banner
ipreco --no-banner 8.8.8.8

# Multiple IPs
ipreco 8.8.8.8 1.1.1.1

# From file
ipreco -f ips.txt

# Include WHOIS
ipreco --whois 8.8.8.8

# Merge Shodan + Censys ports into one section per IP
ipreco --merge --shodan-key KEY --censys-token TOKEN 8.8.8.8

# JSON to file
ipreco -f ips.txt -o ipinfo.json

# JSON to stdout
ipreco 8.8.8.8 --json

# Pipe IPs from stdin (e.g. from file)
cat ip.txt | ipreco -o ipinfo.json

# Merge ports in an existing ipreco JSON file
ipreco -m ipinfo.json -o merged.json
```

## Storing API keys (.env)

Keys are stored in **`~/.ipreco/.env`**. Save them once, then run lookups without passing keys on the command line.

```bash
# Save Shodan API key (prompts; asks to replace if already set)
ipreco --insert-shodan

# Save Censys API token (Personal Access Token; Censys uses token only, no API ID)
ipreco --insert-censys
```

If a key already exists, you are asked whether to replace it. Optional: set `CENSYS_ORGANIZATION_ID` in the same .env for Censys Platform API.

## Output

For each IP:

- **WHOIS** — Shown only when `--whois` is passed (RIPE/ARIN etc.).
- **Shodan** — With key: full API; without: InternetDB (open ports and CVEs if any).
- **Censys** — With token: Platform API v3; legacy id/secret also supported.

Each section lists **open ports** and **brief info** per port. With `--merge`, a single **[Open ports]** list per IP combines Shodan and Censys (merged by port number). With `-o` or `--json`, output is JSON; with `--merge` the JSON has only `ip` and `ports` per entry.

## License

Use and modify as you like. No warranty.
