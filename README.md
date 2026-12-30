# Development of Anti-Cryptojacking Detection System (ACDS) Against Covert Cryptocurrency Mining for Website Security

A 5-layer Python command-line tool that detects covert in-browser cryptocurrency mining.

**Author:** Aliy Hakimi bin Jamal Shupardi (`52215224118`)
**Programme:** Bachelor of Information Technology (Hons.) in Computer System Security
**Institution:** Universiti Kuala Lumpur Malaysian Institute of Information Technology (UniKL MIIT)
**Date:** December 2026 (Final Year Project)
**Version:** 3.1

## Detection architecture and scoring

| Layer | Technique | Detail | Score |
|---|---|---|---|
| 1. Static Regex | HTML and up to 10 external JS files (each truncated at 1,500,000 characters) checked against 14 signatures | `coinhive`, `coin-hive`, `cryptonight`, `cryptoloot`, `minero.cc`, `webminer`/`webminepool`, `deepminer`, `jsecoin`, `authedmine`, `stratum+tcp`/`ssl`, `CoinImp`, `new CryptoNoter`, `mining.subscribe`/`submit`/`authorize`, `hashrate` near `wasm`/`worker` | +2 |
| 2. Chromium Sandbox | Isolated headless Playwright context | 45 s navigation timeout (`NAV_TIMEOUT_MS = 45000`) | - |
| 3. V8 Runtime Hooks | Hooks installed before page scripts run | WebAssembly use | +1 |
| | | Web Worker / SharedWorker creation | +1 |
| 4. CDP CPU Telemetry | Renderer CPU time sampled every 1.0 s (`CPU_DELTA_THRESHOLD = 0.18` CPU-s/s) | At least 4 samples over threshold in one window (`SUSTAINED_MIN = 4`), or at least 2 in each of at least 2 windows (`PERSIST_WINDOW_MIN = 2`, `PERSIST_WINDOWS_REQ = 2`) | +2 |
| 5. WebSocket Stratum Inspection | Structured JSON-RPC method matching | See below | +4 |

**Layer 5 matching.** The 11 listed methods are `mining.subscribe`, `mining.authorize`, `mining.submit`, `mining.notify`, `mining.set_difficulty`, `login`, `job`, `submit`, `getjob`, `auth` and `authed`. Any method starting with `mining.` matches directly. The generic names match only when the message has pool parameter keys (`pass`, `agent`, `job_id`, `nonce`, `result`, `algo`, `blob`, `target`) or the WebSocket URL has a pool hint (`pool`, `stratum`, `xmr`, `monero`, `coinhive`, `cryptonight`, `webminer`).

**CPU rules (`--cpu-rule`, new in v3.1).** The Layer 4 row above is the default `v3` rule. `persistent` needs at least 2 samples over threshold in each of at least 2 windows. `corroborated` is `persistent`, but CPU load earns +2 only when another signal is present (static hit, WebAssembly, Worker, Stratum or undecodable WebSocket frames). CPU load alone earns +1. Both new rules need `--windows 2` or more; with one window they use the `v3` CPU test.

### Verdicts

| Verdict | Condition |
|---|---|
| `INFECTED` | score >= 4, or Stratum traffic detected |
| `SUSPICIOUS` | score 2 to 3 |
| `SAFE` | score < 2 |

## Quick start (Windows 11 PowerShell)

```powershell
pip install -r requirements.txt
playwright install chromium

# Single URL
python acds.py https://example.com --no-prompt

# Batch, 3 windows of 10 s each
python acds.py --batch targets.example.csv --duration 10 --windows 3 --run-id run_01

# v3.1 settings used in the final evaluation
python acds.py --batch targets.example.csv --duration 10 --windows 3 --warmup 5 --cpu-rule corroborated --no-prompt

# Ablation example: disable the CPU layer
python acds.py --url https://example.com --ablation no_cpu --no-prompt
```

The second entry in `targets.example.csv` is a placeholder for your own local lab page. No test page is included. To use it, serve your own `test-page.html` with `python -m http.server 8000 --bind 127.0.0.1`.

## CLI reference

| Argument | Default | Description |
|---|---|---|
| `url` (positional) | - | Target URL |
| `--url URL` | - | Target URL (flag alias) |
| `--batch FILE` | - | CSV/text file, one URL per line, optional label in column 2 |
| `--headed` | off | Show the browser window |
| `--duration N` | `10` | Seconds per observation window |
| `--windows N` | `1` | Number of observation windows |
| `--multi-window` | off | Use 3 windows if `--windows` is 1 |
| `--ablation MODE` | `full` | `full`, `static_only`, `no_static`, `dynamic_only`, `no_hooks`, `no_cpu`, `no_stratum` |
| `--repeat N` | `1` | Consecutive scans per URL |
| `--run-id ID` | `run_01` | Batch identifier written to the CSV |
| `--output FILE`, `--export-log FILE` | `acds_audit_log_v31.csv` | Audit CSV path (relative paths resolve to the script folder) |
| `--trace-csv FILE` | off | Per-second CPU/heap trace CSV |
| `--warmup N` | `0` | Seconds to wait after page load before CPU sampling |
| `--cpu-rule RULE` | `v3` | `v3`, `persistent` or `corroborated` |
| `--no-prompt` | off | Do not pause for Enter before detailed results |

`dynamic_only` behaves the same as `no_static`. Run with no URL and no `--batch` for interactive mode.

## Output

- **Audit log** (`acds_audit_log_v31.csv`): 38-column forensic record per scan.
- **Trace log** (`--trace-csv`): optional 10-column per-second record. Name it `trace_*.csv` so Git ignores it.
- `psutil` is optional. It is used only for the process-tree RAM (RSS) metric.

## What changed in v3.1

- A missing page (HTTP 404 and other errors) is logged as `ERROR`, not `SAFE`. HTTP 401, 403 and 429 are recorded, because the site may have served a bot wall.
- New `--warmup` and `--cpu-rule` options. Without them, scoring is the same as v3.
- The audit log has 3 new columns: HTTP status, warm-up and CPU rule.

## Ethical and responsible testing

This tool is intended strictly for authorised security auditing, website defence, and isolated localhost or controlled lab testing. Scan only sites you own or have permission to test. Visiting a site loads its code in a real browser, so test untrusted targets in an isolated environment.

## License

MIT. See [LICENSE](LICENSE).
