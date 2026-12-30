import argparse
import asyncio
import csv
import datetime
import json
import os
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

from playwright.async_api import async_playwright

try:
    import psutil  # optional: used to measure process-tree RAM RSS overhead
except ImportError:
    psutil = None

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
DEFAULT_CSV_FILE = "acds_audit_log_v31.csv"
CSV_HEADERS = [
    # Original 19 baseline columns
    "Timestamp", "Target URL", "Label", "Mode", "Final Verdict", "Threat Type",
    "Score", "Reasons", "Max CPU Delta (s)", "Samples Over Threshold",
    "Avg JS Heap (MB)", "WebAssembly Detected", "Web Workers Spawned",
    "Stratum Detected", "Static Hits", "Evidence", "Tool RSS (MB)",
    "Scan Seconds", "Error",
    # acds_2.py columns (20-23)
    "Run ID", "Ablation", "Opaque WS Frames", "Window CPU Breaches",
    # New v3 explainability & experiment columns (24-35)
    "Duration Per Window (s)", "Window Count", "Layers Evaluated",
    "L1 Static Score", "L3 Wasm Score", "L3 Worker Score",
    "L4 CPU Score", "L5 Stratum Score",
    "JS Heap Start (MB)", "JS Heap End (MB)",
    "Stratum Methods", "Stratum Frame Count",
    # v3.1 columns (36-38)
    "HTTP Status", "Warmup (s)", "CPU Rule",
]

TRACE_HEADERS = [
    "Timestamp", "Run ID", "Ablation", "Target URL", "Label",
    "Elapsed Sec", "Window Index", "CPU Delta (s)", "Over Threshold",
    "JS Heap (MB)",
]

CPU_DELTA_THRESHOLD = 0.18   # CPU-seconds consumed per 1-second sample
CPU_WARN_THRESHOLD = 0.08    # only used for yellow colouring
SAMPLE_INTERVAL = 1.0        # seconds between CPU samples
DEFAULT_DURATION = 10        # seconds per observation window
SUSTAINED_MIN = 4            # breaches inside a single window to flag sustained CPU
PERSIST_WINDOW_MIN = 2       # breaches per window across >= 2 windows (catches steady throttled miners)
PERSIST_WINDOWS_REQ = 2      # number of windows meeting PERSIST_WINDOW_MIN
NAV_TIMEOUT_MS = 45000

# Scoring weights (verdict = INFECTED if score >= INFECTED_SCORE or Stratum seen)
W_WASM, W_WORKER, W_CPU, W_STATIC, W_STRATUM = 1, 1, 2, 2, 4
INFECTED_SCORE = 4
SUSPICIOUS_SCORE = 2

# v3.1 CPU rules (choose with --cpu-rule):
#   v3           - original rule: >= 4 breaches in one window, OR >= 2 breaches in >= 2 windows
#   persistent   - >= 2 breaches in >= 2 windows (falls back to the v3 rule when only 1 window is used)
#   corroborated - persistent, and CPU earns its full +2 only when a second signal is present
#                  (static hit, Wasm, Worker, Stratum, or opaque WebSocket frames); CPU alone earns +1
CPU_RULE_CHOICES = ["v3", "persistent", "corroborated"]
W_CPU_ALONE = 1

# 401/403/429 usually mean a bot wall: the page that rendered is still analysed, and the
# status is logged. Any other status >= 400 means the target page does not exist, so it is an ERROR.
BLOCKED_STATUSES = {401, 403, 429}

ABLATION_CHOICES = [
    "full", "static_only", "no_static", "dynamic_only",
    "no_hooks", "no_cpu", "no_stratum",
]

# Structured Stratum / pool JSON-RPC methods (exact match, not substring)
STRATUM_METHODS = {
    "mining.subscribe", "mining.authorize", "mining.submit", "mining.notify",
    "mining.set_difficulty", "login", "job", "submit", "getjob",
    "auth", "authed",
}
# Keys that, together with a generic method name, indicate a pool conversation
POOL_PARAM_KEYS = {"pass", "agent", "job_id", "nonce", "result", "algo", "blob", "target"}
KNOWN_POOL_HINTS = ("pool", "stratum", "xmr", "monero", "coinhive", "cryptonight", "webminer")

# Static signatures for pre-execution scanning
STATIC_SIGNATURES = [
    r"coinhive", r"coin-hive", r"cryptonight", r"cryptoloot", r"minero\.cc",
    r"webmine(?:r|pool)", r"deepminer", r"jsecoin", r"authedmine", r"stratum\+(?:tcp|ssl)",
    r"CoinImp", r"new\s+CryptoNoter", r"mining\.(?:subscribe|submit|authorize)",
    r"hashrate.{0,40}(?:wasm|worker)|(?:wasm|worker).{0,40}hashrate",
]
STATIC_REGEX = re.compile("|".join(STATIC_SIGNATURES), re.IGNORECASE)
MAX_EXTERNAL_SCRIPTS = 10
MAX_SCRIPT_BYTES = 1_500_000

# --------------------------------------------------------------------------- #
# Terminal colours
# --------------------------------------------------------------------------- #
CLR_RESET, CLR_BOLD, CLR_FAINT = "\033[0m", "\033[1m", "\033[2m"
CLR_RED, CLR_GREEN, CLR_YELLOW = "\033[91m", "\033[92m", "\033[93m"
CLR_CYAN, CLR_WHITE = "\033[96m", "\033[97m"
BG_RED, BG_GREEN, BG_YELLOW = "\033[41m\033[37m", "\033[42m\033[30m", "\033[43m\033[30m"

if os.name == "nt":
    os.system("")  # enables ANSI escape codes in classic Windows consoles

# Cache resolved output CSV path per requested path so a header mismatch creates
# ONE fallback file for the whole batch instead of renaming/overwriting old data.
_RESOLVED_CSV_PATHS = {}


# --------------------------------------------------------------------------- #
# Per-scan state & verdict
# --------------------------------------------------------------------------- #
@dataclass
class ScanState:
    wasm: bool = False
    worker: bool = False
    stratum: bool = False
    stratum_methods: list = field(default_factory=list)
    stratum_frame_count: int = 0
    static_hits: list = field(default_factory=list)
    evidence: list = field(default_factory=list)
    cpu_samples: list = field(default_factory=list)
    heap_samples: list = field(default_factory=list)
    trace_rows: list = field(default_factory=list)
    js_heap_start_mb: float = 0.0
    js_heap_end_mb: float = 0.0
    opaque_ws_count: int = 0
    http_status: int = 0
    window_cpu_breaches: list = field(default_factory=list)


@dataclass
class Verdict:
    label: str
    threat_type: str
    score: int
    reasons: list
    l1_score: int = 0
    l3_wasm_score: int = 0
    l3_worker_score: int = 0
    l4_cpu_score: int = 0
    l5_stratum_score: int = 0


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def print_ascii_banner():
    print(f"""{CLR_CYAN}{CLR_BOLD}
    █████╗  ██████╗██████╗ ███████╗     ██████╗██╗     ██╗
   ██╔══██╗██╔════╝██╔══██╗██╔════╝    ██╔════╝██║     ██║
   ███████║██║     ██║  ██║███████╗    ██║     ██║     ██║
   ██╔══██║██║     ██║  ██║╚════██║    ██║     ██║     ██║
   ██║  ██║╚██████╗██████╔╝███████║    ╚██████╗███████╗██║
   ╚═╝  ╚═╝ ╚═════╝╚═════╝ ╚══════╝     ╚═════╝╚══════╝╚═╝{CLR_RESET}
   {CLR_FAINT}Anti-Cryptojacking Detection System Framework (v3.1){CLR_RESET}
    """)


def normalize_url(raw):
    """Validate and normalise user input. Returns a URL string or None."""
    raw = (raw or "").strip()
    if not raw or " " in raw:
        return None
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    if "." not in parsed.hostname and parsed.hostname != "localhost":
        return None
    return raw


def ablation_flags(ablation_mode):
    """Return active layer booleans and human-readable layers string."""
    use_static = ablation_mode not in ("no_static", "dynamic_only")
    use_sandbox = ablation_mode != "static_only"
    use_hooks = ablation_mode not in ("static_only", "no_hooks")
    use_cpu = ablation_mode not in ("static_only", "no_cpu")
    use_stratum = ablation_mode not in ("static_only", "no_stratum")

    layers = []
    if use_static:
        layers.append("1")
    if use_sandbox:
        layers.append("2")
    if use_hooks:
        layers.append("3")
    if use_cpu:
        layers.append("4")
    if use_stratum:
        layers.append("5")
    return use_static, use_sandbox, use_hooks, use_cpu, use_stratum, ",".join(layers)


def generate_terminal_bar(value, max_expected=0.5, bar_length=20):
    fraction = min(max(value, 0.0) / max_expected, 1.0)
    filled = int(fraction * bar_length)
    color = CLR_RED if value > CPU_DELTA_THRESHOLD else (CLR_YELLOW if value > CPU_WARN_THRESHOLD else CLR_GREEN)
    return f"{color}{'█' * filled}{CLR_RESET}{CLR_FAINT}{'░' * (bar_length - filled)}{CLR_RESET}"


def describe_error(exc):
    msg = str(exc)
    if isinstance(exc, TargetHTTPError):
        return msg
    if "ERR_NAME_NOT_RESOLVED" in msg:
        return "DNS failure: domain could not be resolved (net::ERR_NAME_NOT_RESOLVED)"
    if "ERR_CONNECTION_REFUSED" in msg:
        return "Connection refused by target"
    if "ERR_CERT" in msg or "SSL" in msg:
        return "TLS/certificate error"
    if "Timeout" in msg:
        return "Navigation timed out"
    return msg.splitlines()[0][:200] if msg else exc.__class__.__name__


class TargetHTTPError(Exception):
    """The target answered with an HTTP error, so there is no page to judge."""


def check_http_status(status, state):
    state.http_status = status
    if status in BLOCKED_STATUSES:
        print(f"    {CLR_YELLOW}[!] HTTP {status}: possible bot wall; analysing the page that was served.{CLR_RESET}")
    elif status >= 400:
        raise TargetHTTPError(f"HTTP {status}: target page not available")


def resolve_script_url(base_url, src):
    """Resolve relative, root-relative, protocol-relative, and absolute <script src> URLs."""
    src = (src or "").strip()
    if not src or src.lower().startswith(("data:", "javascript:", "blob:")):
        return None
    full = urljoin(base_url, src)
    parsed = urlparse(full)
    if parsed.scheme not in ("http", "https"):
        return None
    return full


# --------------------------------------------------------------------------- #
# Layer 1: Static source scanning
# --------------------------------------------------------------------------- #
async def run_static_source_scanning(request_ctx, url, state, strict=False):
    print(f"  {CLR_CYAN}[Layer 1/5] STATIC SOURCE SCANNING{CLR_RESET}")
    try:
        resp = await request_ctx.get(url, timeout=20000)
        html = (await resp.text())[:MAX_SCRIPT_BYTES]
        check_http_status(resp.status, state)
    except TargetHTTPError:
        raise
    except Exception as exc:
        if strict:
            raise
        print(f"    {CLR_YELLOW}[!] Static fetch skipped: {describe_error(exc)}{CLR_RESET}\n")
        return

    corpus = {url: html}
    srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.IGNORECASE)
    seen_urls = {url}
    for src in srcs:
        if len(seen_urls) - 1 >= MAX_EXTERNAL_SCRIPTS:
            break
        full = resolve_script_url(url, src)
        if not full or full in seen_urls:
            continue
        seen_urls.add(full)
        try:
            r = await request_ctx.get(full, timeout=10000)
            if r.ok:  # an error page is not the script
                corpus[full] = (await r.text())[:MAX_SCRIPT_BYTES]
        except Exception:
            continue

    for source, text in corpus.items():
        for m in STATIC_REGEX.finditer(text):
            hit = f"{m.group(0)[:40]} @ {source[:60]}"
            if hit not in state.static_hits:
                state.static_hits.append(hit)

    print(f"    [+] Scanned {len(corpus)} resource(s) against {len(STATIC_SIGNATURES)} signatures.")
    if state.static_hits:
        print(f"    {CLR_RED}✘ Static signatures matched: {len(state.static_hits)}{CLR_RESET}")
        for h in state.static_hits[:5]:
            print(f"      - {h}")
        print()
    else:
        print(f"    {CLR_GREEN}✔ No static signatures matched (continuing to dynamic analysis){CLR_RESET}\n")


# --------------------------------------------------------------------------- #
# Layer 5: Stratum / WebSocket inspection
# --------------------------------------------------------------------------- #
def match_stratum_method(obj, ws_url=""):
    """Return matched method name if JSON object matches Stratum/pool rules, else None."""
    if not isinstance(obj, dict):
        return None
    method = str(obj.get("method", "")).strip().lower()
    params = obj.get("params")
    keys = {str(k).lower() for k in obj.keys()}
    if isinstance(params, dict):
        keys |= {str(k).lower() for k in params.keys()}
    if method.startswith("mining."):
        return method
    if method in STRATUM_METHODS:
        # Generic names (e.g., login/auth/submit/job) require pool-specific keys or URL hints
        if (keys & POOL_PARAM_KEYS) or any(h in ws_url.lower() for h in KNOWN_POOL_HINTS):
            return method
    return None


def inspect_websocket_frame(payload, state, ws_url=""):
    """Payload can be str or bytes; Stratum is newline-delimited JSON."""
    if isinstance(payload, (bytes, bytearray)):
        try:
            payload = bytes(payload).decode("utf-8")
        except UnicodeDecodeError:
            # Binary/opaque frame: counted for audit logging, never triggers a verdict alone
            state.opaque_ws_count += 1
            if (state.wasm or state.worker) and len(state.evidence) < 5:
                state.evidence.append(
                    f"Non-fatal: opaque/binary WS frame ({len(payload)}B) with Wasm/Worker active")
            return False

    matched_any = False
    for line in str(payload).splitlines() or [str(payload)]:
        line = line.strip()
        if not line or line[0] not in "{[":
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        items = data if isinstance(data, list) else [data]
        for item in items:
            matched_method = match_stratum_method(item, ws_url)
            if matched_method:
                if not state.stratum:
                    print(f"\n  {BG_RED}{CLR_BOLD} ✘ STRATUM PROTOCOL TRAPPED via Network Interceptor {CLR_RESET}")
                state.stratum = True
                state.stratum_frame_count += 1
                matched_any = True
                if matched_method not in state.stratum_methods and len(state.stratum_methods) < 10:
                    state.stratum_methods.append(matched_method)
                if len(state.evidence) < 5:
                    state.evidence.append(f"{ws_url[:60]} :: {line[:150]}")
    return matched_any


# --------------------------------------------------------------------------- #
# Layer 3: JS hooks injected before any page script runs
# --------------------------------------------------------------------------- #
INIT_SCRIPT = """
(() => {
  const flag = (n) => { try { window[n](); } catch (e) {} };
  const hookFn = (obj, name, flagName) => {
    const orig = obj && obj[name];
    if (typeof orig !== 'function') return;
    obj[name] = function (...args) { flag(flagName); return orig.apply(this, args); };
    try { Object.defineProperty(obj[name], 'name', { value: name }); } catch (e) {}
    try { obj[name].toString = () => orig.toString(); } catch (e) {}
  };
  const hookCtor = (obj, name, flagName) => {
    const Orig = obj && obj[name];
    if (typeof Orig !== 'function') return;
    obj[name] = new Proxy(Orig, {
      construct(target, args, newTarget) { flag(flagName); return Reflect.construct(target, args, newTarget); }
    });
  };
  if (typeof WebAssembly === 'object') {
    ['instantiate', 'compile', 'instantiateStreaming', 'compileStreaming']
      .forEach(n => hookFn(WebAssembly, n, 'acdsFlagWasm'));
    ['Module', 'Instance'].forEach(n => hookCtor(WebAssembly, n, 'acdsFlagWasm'));
  }
  hookCtor(window, 'Worker', 'acdsFlagWorker');
  hookCtor(window, 'SharedWorker', 'acdsFlagWorker');
})();
"""


# --------------------------------------------------------------------------- #
# Layer 4: CPU & JS heap telemetry (process-level so Web Workers are included)
# --------------------------------------------------------------------------- #
async def renderer_cpu_seconds(browser_cdp):
    """Total cumulative CPU time of all renderer processes (includes worker threads)."""
    info = await browser_cdp.send("SystemInfo.getProcessInfo")
    return sum(p.get("cpuTime", 0.0) for p in info.get("processInfo", []) if p.get("type") == "renderer")


async def page_heap_mb(page_cdp):
    raw = await page_cdp.send("Performance.getMetrics")
    metrics = {m["name"]: m["value"] for m in raw["metrics"]}
    return metrics.get("JSHeapUsedSize", 0) / (1024 * 1024)


def tool_overhead():
    """Aggregate RSS (MB) of this tool's whole process tree (Python + spawned Chromium)."""
    if not psutil:
        return ""
    me = psutil.Process()
    procs = [me] + me.children(recursive=True)
    rss = 0
    for p in procs:
        try:
            rss += p.memory_info().rss
        except psutil.Error:
            pass
    return rss / (1024 * 1024)


# --------------------------------------------------------------------------- #
# Verdict engine
# --------------------------------------------------------------------------- #
def evaluate(state, ablation_mode="full", cpu_rule="v3"):
    use_static, _, use_hooks, use_cpu, use_stratum, _ = ablation_flags(ablation_mode)

    over = sum(1 for c in state.cpu_samples if c > CPU_DELTA_THRESHOLD)

    # Sustained CPU rule:
    #  - >= SUSTAINED_MIN (4) breaches in any single window (catches delayed miners in W2/W3), OR
    #  - >= PERSIST_WINDOW_MIN (2) breaches in at least PERSIST_WINDOWS_REQ (2) windows
    #    (catches steady throttled miners like [3, 3, 3] or [2, 2, 0]).
    #    (Per-window counts remain logged in 'Window CPU Breaches' for strict post-hoc analysis.)
    if state.window_cpu_breaches:
        single_window_hit = any(b >= SUSTAINED_MIN for b in state.window_cpu_breaches)
        cross_window_hit = sum(b >= PERSIST_WINDOW_MIN for b in state.window_cpu_breaches) >= PERSIST_WINDOWS_REQ
        if cpu_rule != "v3" and len(state.window_cpu_breaches) > 1:
            sustained_cpu = cross_window_hit
        else:
            sustained_cpu = single_window_hit or cross_window_hit
    else:
        sustained_cpu = over >= SUSTAINED_MIN

    l1_score = W_STATIC if (state.static_hits and use_static) else 0
    l3_wasm_score = W_WASM if (state.wasm and use_hooks) else 0
    l3_worker_score = W_WORKER if (state.worker and use_hooks) else 0
    l4_cpu_score = W_CPU if (sustained_cpu and use_cpu) else 0
    l5_stratum_score = W_STRATUM if (state.stratum and use_stratum) else 0

    if l4_cpu_score and cpu_rule == "corroborated":
        second_signal = (l1_score or l3_wasm_score or l3_worker_score or l5_stratum_score
                         or (use_stratum and state.opaque_ws_count > 0))
        if not second_signal:
            l4_cpu_score = W_CPU_ALONE

    stratum = l5_stratum_score > 0
    score = l1_score + l3_wasm_score + l3_worker_score + l4_cpu_score + l5_stratum_score
    reasons = []

    if l5_stratum_score:
        reasons.append("Stratum/pool protocol on WebSocket")
    if l4_cpu_score:
        breach_str = "/".join(str(b) for b in state.window_cpu_breaches) or str(over)
        reasons.append(f"Sustained CPU load ({over}/{len(state.cpu_samples)} samples > {CPU_DELTA_THRESHOLD}s; win={breach_str})")
    if l1_score:
        reasons.append(f"Static miner signature(s): {len(state.static_hits)}")
    if l3_wasm_score:
        reasons.append("WebAssembly compiled/instantiated")
    if l3_worker_score:
        reasons.append("Web Worker spawned")

    if stratum or score >= INFECTED_SCORE:
        label = "INFECTED (Cryptojacking Threat Flagged)"
    elif score >= SUSPICIOUS_SCORE:
        label = "SUSPICIOUS (Manual Review Recommended)"
    else:
        label = "SAFE / CLEAN"

    if label.startswith("SAFE"):
        threat = "None"
    elif l3_wasm_score:
        threat = "Wasm-based miner"
    else:
        threat = "JavaScript-based miner"

    return Verdict(
        label=label, threat_type=threat, score=score, reasons=reasons,
        l1_score=l1_score, l3_wasm_score=l3_wasm_score,
        l3_worker_score=l3_worker_score, l4_cpu_score=l4_cpu_score,
        l5_stratum_score=l5_stratum_score,
    ), over, sustained_cpu


# --------------------------------------------------------------------------- #
# Non-destructive CSV logging
# --------------------------------------------------------------------------- #
def resolve_output_path(requested_path, expected_headers):
    """Never rename or overwrite an existing CSV with incompatible headers."""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    if not os.path.isabs(requested_path):
        primary = os.path.join(base_dir, requested_path)
    else:
        primary = requested_path

    cache_key = (primary, tuple(expected_headers))
    if cache_key in _RESOLVED_CSV_PATHS:
        return _RESOLVED_CSV_PATHS[cache_key]

    resolved = primary
    if os.path.isfile(primary):
        try:
            with open(primary, encoding="utf-8", newline="") as f:
                first = next(csv.reader(f), [])
        except Exception:
            first = []
        if first and first != expected_headers:
            stem, ext = os.path.splitext(primary)
            stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            resolved = f"{stem}_{stamp}{ext or '.csv'}"
            print(f"    {CLR_YELLOW}[!] Existing '{primary}' uses a different CSV schema.{CLR_RESET}")
            print(f"    {CLR_YELLOW}[!] Leaving it untouched and writing to '{resolved}'.{CLR_RESET}\n")

    _RESOLVED_CSV_PATHS[cache_key] = resolved
    return resolved


def write_csv_rows(requested_path, headers, rows):
    if not rows:
        return
    primary = resolve_output_path(requested_path, headers)
    base_dir = os.path.dirname(os.path.abspath(__file__))
    stem, ext = os.path.splitext(os.path.basename(primary))
    stamp = int(time.time())

    candidates = [
        primary,
        os.path.join(base_dir, f"{stem}_{stamp}{ext or '.csv'}"),
        os.path.join(os.path.expanduser("~"), f"{stem}_{stamp}{ext or '.csv'}"),
    ]

    for idx, path in enumerate(candidates):
        try:
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            exists = os.path.isfile(path)
            with open(path, "a", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                if not exists:
                    w.writerow(headers)
                w.writerows(rows)
            if idx > 0:
                print(f"    {CLR_YELLOW}[!] '{primary}' was locked (open in Excel?).{CLR_RESET}")
            print(f"    {CLR_GREEN}✔ Logged {len(rows)} row(s) to {path}{CLR_RESET}")
            return
        except PermissionError:
            continue
        except Exception as exc:
            print(f"    {CLR_RED}✘ Could not write CSV '{path}': {exc}{CLR_RESET}")
            return

    print(f"    {CLR_RED}✘ Could not write to any CSV location.{CLR_RESET}")


def csv_row(url, label, mode, v, state, max_cpu, over, avg_heap, tool_rss, secs,
            error="", run_id="", ablation="full", duration=DEFAULT_DURATION,
            windows=1, layers_evaluated="", warmup=0, cpu_rule="v3"):
    return [
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), url, label, mode,
        v.label if v else "ERROR", v.threat_type if v else "", v.score if v else "",
        " | ".join(v.reasons) if v else "", f"{max_cpu:.4f}", over, f"{avg_heap:.2f}",
        state.wasm, state.worker, state.stratum, len(state.static_hits),
        " || ".join(state.evidence + state.static_hits[:3])[:600],
        f"{tool_rss:.1f}" if tool_rss != "" else "", f"{secs:.1f}", error,
        run_id, ablation, state.opaque_ws_count,
        "/".join(str(b) for b in state.window_cpu_breaches),
        duration, windows, layers_evaluated,
        v.l1_score if v else "", v.l3_wasm_score if v else "",
        v.l3_worker_score if v else "", v.l4_cpu_score if v else "",
        v.l5_stratum_score if v else "",
        f"{state.js_heap_start_mb:.2f}" if state.heap_samples else "",
        f"{state.js_heap_end_mb:.2f}" if state.heap_samples else "",
        "|".join(state.stratum_methods), state.stratum_frame_count,
        state.http_status or "", warmup, cpu_rule,
    ]


def print_verdict_summary(url, verdict, state, sustained, over, total_blocks,
                          ablation, layers_evaluated, elapsed, interactive):
    if verdict.label.startswith("INFECTED"):
        print(f"\n  {CLR_RED}{CLR_BOLD}[-] {url} is malicious!{CLR_RESET}")
        banner = f"{BG_RED}{CLR_BOLD}  🚨 VERDICT: {verdict.label}  {CLR_RESET}"
    elif verdict.label.startswith("SUSPICIOUS"):
        print(f"\n  {CLR_YELLOW}{CLR_BOLD}[?] {url} looks suspicious.{CLR_RESET}")
        banner = f"{BG_YELLOW}{CLR_BOLD}  ⚠️  VERDICT: {verdict.label}  {CLR_RESET}"
    else:
        print(f"\n  {CLR_GREEN}{CLR_BOLD}[+] {url} appears safe.{CLR_RESET}")
        banner = f"{BG_GREEN}{CLR_BOLD}  🛡️ VERDICT: {verdict.label}  {CLR_RESET}"
    print(f"  {CLR_FAINT}[~] Scan completed in {elapsed:.1f}s{CLR_RESET}")

    if interactive:
        input(f"  {CLR_BOLD}[~] Press Enter to show detailed result metrics...{CLR_RESET}")

    yn = lambda b: f"{CLR_RED}■ YES{CLR_RESET}" if b else f"{CLR_GREEN}■ NO{CLR_RESET}"
    print(f"\n    [SUMMARY EVALUATION MATRIX]")
    print(f"    » Ablation / active layers           : {ablation} (L{layers_evaluated})")
    print(f"    » Static miner signatures found      : {yn(bool(state.static_hits))} (L1={verdict.l1_score})")
    print(f"    » WebAssembly activity               : {yn(state.wasm)} (L3={verdict.l3_wasm_score})")
    print(f"    » Web Worker spawns                  : {yn(state.worker)} (L3={verdict.l3_worker_score})")
    print(f"    » Sustained CPU load                 : {yn(sustained)} ({over}/{total_blocks} samples, L4={verdict.l4_cpu_score})")
    print(f"    » CPU breaches per window            : {state.window_cpu_breaches}")
    print(f"    » Stratum/pool WebSocket traffic     : {yn(state.stratum)} (frames={state.stratum_frame_count}, L5={verdict.l5_stratum_score})")
    if state.stratum_methods:
        print(f"    » Stratum methods matched            : {', '.join(state.stratum_methods)}")
    print(f"    » Opaque binary WS frames            : {state.opaque_ws_count}")
    print(f"    » Threat type / total score          : {verdict.threat_type} / {verdict.score}")
    print(f"\n  {banner}\n")


# --------------------------------------------------------------------------- #
# Core scan
# --------------------------------------------------------------------------- #
async def audit_url(url, headless=True, duration=DEFAULT_DURATION, label="",
                    interactive=False, windows=1, ablation="full",
                    run_id="run_01", output_csv=DEFAULT_CSV_FILE, trace_csv=None,
                    warmup=0, cpu_rule="v3"):
    state = ScanState()
    use_static, use_sandbox, use_hooks, use_cpu, use_stratum, layers_evaluated = ablation_flags(ablation)
    windows = max(int(windows), 1)
    duration = max(int(duration), 1)
    total_blocks = duration * windows
    started = time.time()
    max_cpu, over, avg_heap, tool_rss = 0.0, 0, 0.0, ""
    mode = "static" if not use_sandbox else ("headless" if headless else "headed")

    user_agent = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    )

    async with async_playwright() as p:
        # ---- True Layer 1 static-only path (NO Chromium launched) ---- #
        if not use_sandbox:
            print(f"  {CLR_CYAN}[Ablation: static_only] SKIPPING CHROMIUM LAUNCH (Layer 1 only){CLR_RESET}")
            req_ctx = None
            try:
                req_ctx = await p.request.new_context(
                    ignore_https_errors=True,
                    user_agent=user_agent,
                )
                await run_static_source_scanning(req_ctx, url, state, strict=True)
                tool_rss = tool_overhead() if psutil else ""
                verdict, over, sustained = evaluate(state, ablation, cpu_rule)
                elapsed = time.time() - started
                print_verdict_summary(
                    url, verdict, state, sustained, over, 0,
                    ablation, layers_evaluated, elapsed, interactive,
                )
                write_csv_rows(output_csv, CSV_HEADERS, [csv_row(
                    url, label, mode, verdict, state, 0.0, 0, 0.0, tool_rss, elapsed,
                    run_id=run_id, ablation=ablation, duration=duration,
                    windows=windows, layers_evaluated=layers_evaluated,
                    warmup=warmup, cpu_rule=cpu_rule,
                )])
                print()
                return verdict.label
            except Exception as exc:
                err = describe_error(exc)
                tool_rss = tool_overhead() if psutil else ""
                elapsed = time.time() - started
                print(f"  {CLR_RED}─ Static scan failed: {err}{CLR_RESET}")
                write_csv_rows(output_csv, CSV_HEADERS, [csv_row(
                    url, label, mode, None, state, 0.0, 0, 0.0, tool_rss, elapsed,
                    error=err, run_id=run_id, ablation=ablation, duration=duration,
                    windows=windows, layers_evaluated=layers_evaluated,
                    warmup=warmup, cpu_rule=cpu_rule,
                )])
                print()
                return "ERROR"
            finally:
                if req_ctx is not None:
                    await req_ctx.dispose()

        # ---- Dynamic sandbox path (Layers 2-5, selectively ablated) ---- #
        print(f"  {CLR_CYAN}[Layer 2/5] DYNAMIC RENDERING ({mode.upper()} MODE | {windows}x{duration}s = {total_blocks}s | ablation={ablation}){CLR_RESET}")
        print(f"    [*] Launching isolated Chromium context...")
        browser = None
        try:
            browser = await p.chromium.launch(headless=headless)
            context = await browser.new_context(
                ignore_https_errors=True,
                service_workers="block",
                accept_downloads=False,
                user_agent=user_agent,
            )
            page = await context.new_page()

            if use_hooks:
                def flag_wasm():
                    if not state.wasm:
                        print(f"    {CLR_YELLOW}⚡ [Layer 3/5] WebAssembly activity intercepted{CLR_RESET}")
                    state.wasm = True

                def flag_worker():
                    if not state.worker:
                        print(f"    {CLR_YELLOW}⚡ [Layer 3/5] Web Worker spawn intercepted{CLR_RESET}")
                    state.worker = True

                await page.expose_function("acdsFlagWasm", flag_wasm)
                await page.expose_function("acdsFlagWorker", flag_worker)
                await page.add_init_script(INIT_SCRIPT)
            else:
                print(f"    {CLR_FAINT}[~] Layer 3 V8 hooks disabled (ablation={ablation}){CLR_RESET}")

            if use_stratum:
                def handle_websocket(ws):
                    print(f"    {CLR_CYAN}➔ [Layer 5/5] WebSocket opened: {ws.url}{CLR_RESET}")
                    ws.on("framereceived", lambda payload: inspect_websocket_frame(payload, state, ws.url))
                    ws.on("framesent", lambda payload: inspect_websocket_frame(payload, state, ws.url))

                page.on("websocket", handle_websocket)
            else:
                print(f"    {CLR_FAINT}[~] Layer 5 WebSocket interceptor disabled (ablation={ablation}){CLR_RESET}")

            if use_static:
                await run_static_source_scanning(context.request, url, state)
            else:
                print(f"  {CLR_FAINT}[Layer 1/5] Static source scanning skipped (ablation={ablation}){CLR_RESET}\n")

            browser_cdp = await browser.new_browser_cdp_session()
            page_cdp = await context.new_cdp_session(page)
            await page_cdp.send("Performance.enable")

            print(f"    [*] Navigating to target...")
            # "load", not "networkidle": miners keep sockets open so networkidle never fires
            response = await page.goto(url, wait_until="load", timeout=NAV_TIMEOUT_MS)
            if response is not None:
                check_http_status(response.status, state)
            print(f"    {CLR_GREEN}✔ Page loaded.{CLR_RESET}\n")

            # Some miners only trigger after basic user interaction
            try:
                await page.mouse.move(200, 200)
                await page.mouse.wheel(0, 400)
            except Exception:
                pass

            if warmup:
                print(f"    [*] Warm-up: letting page-load activity settle for {warmup}s (hooks and sockets stay active)...")
                await asyncio.sleep(warmup)

            if use_cpu:
                print(f"  {CLR_CYAN}[Layer 4/5] BEHAVIOURAL HARDWARE TRACKING ({windows} window(s) × {duration}s; renderer CPU incl. workers){CLR_RESET}")
                print(f"  {CLR_FAINT}  ┌──────────┬──────────────────────┬──────────────────┬──────────────┐{CLR_RESET}")
                print(f"  {CLR_BOLD}  │ INTERVAL │ PERFORMANCE GRAPH    │ CORE CPU DELTA   │ JS HEAP SIZE │{CLR_RESET}")
                print(f"  {CLR_FAINT}  ├──────────┼──────────────────────┼──────────────────┼──────────────┤{CLR_RESET}")

                state.js_heap_start_mb = await page_heap_mb(page_cdp)
                prev = await renderer_cpu_seconds(browser_cdp)
                prev_t = time.monotonic()

                for block in range(1, total_blocks + 1):
                    await asyncio.sleep(SAMPLE_INTERVAL)
                    now = await renderer_cpu_seconds(browser_cdp)
                    now_t = time.monotonic()
                    delta = max(now - prev, 0.0) / max(now_t - prev_t, 1e-6)
                    prev, prev_t = now, now_t
                    heap = await page_heap_mb(page_cdp)
                    state.cpu_samples.append(delta)
                    state.heap_samples.append(heap)
                    win_idx = (block - 1) // duration + 1
                    if (block - 1) % duration == 0:
                        state.window_cpu_breaches.append(0)
                    over_flag = delta > CPU_DELTA_THRESHOLD
                    if over_flag:
                        state.window_cpu_breaches[-1] += 1
                    if trace_csv:
                        state.trace_rows.append([
                            datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            run_id, ablation, url, label,
                            block, win_idx, f"{delta:.4f}", over_flag, f"{heap:.2f}",
                        ])
                    color = CLR_RED if over_flag else CLR_WHITE
                    print(f"  {CLR_FAINT}  │{CLR_RESET} W{win_idx}:{block:02d}    {CLR_FAINT}│{CLR_RESET} "
                          f"{generate_terminal_bar(delta)} {CLR_FAINT}│{CLR_RESET}  {color}{delta:7.4f}s{CLR_RESET}"
                          f"        {CLR_FAINT}│{CLR_RESET} {heap:8.2f} MB {CLR_FAINT}│{CLR_RESET}")
                print(f"  {CLR_FAINT}  └──────────┴──────────────────────┴──────────────────┴──────────────┘{CLR_RESET}")
                state.js_heap_end_mb = state.heap_samples[-1] if state.heap_samples else state.js_heap_start_mb
            else:
                print(f"  {CLR_FAINT}[Layer 4/5] CDP CPU polling disabled (ablation={ablation}); observing {total_blocks}s for hooks/sockets...{CLR_RESET}")
                await asyncio.sleep(total_blocks * SAMPLE_INTERVAL)

            max_cpu = max(state.cpu_samples, default=0.0)
            avg_heap = sum(state.heap_samples) / len(state.heap_samples) if state.heap_samples else 0.0
            tool_rss = tool_overhead() if psutil else ""

            verdict, over, sustained = evaluate(state, ablation, cpu_rule)
            elapsed = time.time() - started
            print_verdict_summary(
                url, verdict, state, sustained, over, total_blocks,
                ablation, layers_evaluated, elapsed, interactive,
            )

            write_csv_rows(output_csv, CSV_HEADERS, [csv_row(
                url, label, mode, verdict, state, max_cpu, over, avg_heap,
                tool_rss, elapsed, run_id=run_id, ablation=ablation,
                duration=duration, windows=windows, layers_evaluated=layers_evaluated,
                    warmup=warmup, cpu_rule=cpu_rule,
            )])
            if trace_csv and state.trace_rows:
                write_csv_rows(trace_csv, TRACE_HEADERS, state.trace_rows)
            print()
            return verdict.label

        except Exception as exc:
            err = describe_error(exc)
            max_cpu = max(state.cpu_samples, default=0.0)
            avg_heap = sum(state.heap_samples) / len(state.heap_samples) if state.heap_samples else 0.0
            over = sum(1 for c in state.cpu_samples if c > CPU_DELTA_THRESHOLD)
            if state.heap_samples:
                state.js_heap_end_mb = state.heap_samples[-1]
            tool_rss = tool_overhead() if psutil else ""
            elapsed = time.time() - started
            print(f"  {CLR_RED}─ Scan failed: {err}{CLR_RESET}")
            write_csv_rows(output_csv, CSV_HEADERS, [csv_row(
                url, label, mode, None, state, max_cpu, over, avg_heap,
                tool_rss, elapsed, error=err, run_id=run_id, ablation=ablation,
                duration=duration, windows=windows, layers_evaluated=layers_evaluated,
                    warmup=warmup, cpu_rule=cpu_rule,
            )])
            if trace_csv and state.trace_rows:
                write_csv_rows(trace_csv, TRACE_HEADERS, state.trace_rows)
            print()
            return "ERROR"
        finally:
            if browser is not None:
                await browser.close()
                print(f"    [*] Browser session closed.\n")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def read_batch_file(path):
    items = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        for row in csv.reader(f):
            if not row or not row[0].strip() or row[0].strip().startswith("#"):
                continue
            url = normalize_url(row[0])
            if url:
                items.append((url, row[1].strip() if len(row) > 1 else ""))
            else:
                print(f"  {CLR_YELLOW}[!] Skipping invalid URL: {row[0]}{CLR_RESET}")
    return items


def main():
    parser = argparse.ArgumentParser(
        description="ACDS-CLI v3.1: Multilayered Deterministic Anti-Cryptojacking Detection Framework"
    )
    parser.add_argument("url", nargs="?", help="Target URL to evaluate (positional).")
    parser.add_argument("--url", dest="url_opt", metavar="URL", help="Target URL to evaluate (flag alias).")
    parser.add_argument("--batch", metavar="FILE", help="CSV/text file with one URL per line (optional 2nd column = label).")
    parser.add_argument("--headed", action="store_true", help="Show the browser window (default: headless).")
    parser.add_argument("--duration", type=int, default=DEFAULT_DURATION,
                        help="Seconds PER window (default: 10). Total = duration * windows.")
    parser.add_argument("--windows", type=int, default=1,
                        help="Number of observation windows (default: 1; use 3 with --duration 10 for 30s).")
    parser.add_argument("--multi-window", action="store_true",
                        help="Shortcut for --windows 3 (if --windows is left at 1).")
    parser.add_argument("--ablation", choices=ABLATION_CHOICES, default="full",
                        help="Ablation mode (dynamic_only behaves identically to no_static).")
    parser.add_argument("--repeat", type=int, default=1, help="Consecutive scans per URL for stability testing.")
    parser.add_argument("--run-id", type=str, default="run_01", help="Batch identifier written to CSV.")
    parser.add_argument("--output", "--export-log", dest="output", default=DEFAULT_CSV_FILE,
                        help=f"Audit CSV output path (default: {DEFAULT_CSV_FILE}).")
    parser.add_argument("--trace-csv", metavar="FILE", default=None,
                        help="Optional per-second CPU/Heap trace CSV for spike & delay plots.")
    parser.add_argument("--warmup", type=int, default=0,
                        help="Seconds to wait after page load before CPU sampling (default: 0).")
    parser.add_argument("--cpu-rule", choices=CPU_RULE_CHOICES, default="v3",
                        help="Sustained-CPU rule (default: v3; persistent/corroborated need --windows 2 or more).")
    parser.add_argument("--no-prompt", action="store_true", help="Never wait for keyboard input.")
    args = parser.parse_args()

    windows = max(args.windows, 1)
    if args.multi_window and windows == 1:
        windows = 3
    duration = max(args.duration, 1)
    repeat = max(args.repeat, 1)
    headless = not args.headed
    target_arg = args.url_opt or args.url

    if windows * duration > 60 and args.batch and args.ablation != "static_only":
        print(f"  {CLR_YELLOW}[!] Warning: {windows} window(s) x {duration}s = {windows * duration}s per URL! "
              f"For 30s total, use --duration 10 --windows 3.{CLR_RESET}")

    extra = dict(
        windows=windows,
        ablation=args.ablation,
        run_id=args.run_id,
        output_csv=args.output,
        trace_csv=args.trace_csv,
        warmup=max(args.warmup, 0),
        cpu_rule=args.cpu_rule,
    )

    if args.batch:
        print_ascii_banner()
        items = read_batch_file(args.batch)
        print(f"  [*] Batch of {len(items)} URL(s) | run_id={args.run_id} | ablation={args.ablation} | "
              f"repeat={repeat} | {windows}x{duration}s = {windows * duration}s/URL\n")
        for i, (url, label) in enumerate(items, 1):
            for r in range(1, repeat + 1):
                rep_tag = f" (rep {r}/{repeat})" if repeat > 1 else ""
                print(f"  {CLR_BOLD}=== [{i}/{len(items)}]{rep_tag} {url} ==={CLR_RESET}")
                asyncio.run(audit_url(url, headless, duration, label, interactive=False, **extra))
        return

    if target_arg:
        url = normalize_url(target_arg)
        if not url:
            print(f"  {CLR_RED}[-] Invalid URL: {target_arg}{CLR_RESET}")
            return
        print_ascii_banner()
        for r in range(1, repeat + 1):
            if repeat > 1:
                print(f"  {CLR_BOLD}=== Repeat {r}/{repeat}: {url} ==={CLR_RESET}")
            asyncio.run(audit_url(url, headless, duration, interactive=not args.no_prompt, **extra))
        return

    while True:
        os.system("cls" if os.name == "nt" else "clear")
        print_ascii_banner()
        print(f"  {CLR_CYAN}[CLI] INTERFACE INITIALIZED{CLR_RESET}")
        print(f"    [?] Enter target URL, e.g. example.com or https://domain.com")
        raw = input(f"  {CLR_BOLD}>] {CLR_RESET}")
        url = normalize_url(raw)
        print("")
        if url:
            print(f"  {CLR_FAINT}[~] Gathering information for ({url}){CLR_RESET}\n")
            for _ in range(repeat):
                asyncio.run(audit_url(url, headless, duration, interactive=not args.no_prompt, **extra))
        else:
            print(f"  {CLR_RED}[-] Error: please enter a valid http(s) URL.{CLR_RESET}\n")

        print(f"  {CLR_WHITE}{'─' * 60}{CLR_RESET}")
        if input(f"  {CLR_BOLD}[?] Check another website? (y/n): {CLR_RESET}").strip().lower() != "y":
            print(f"\n  {CLR_CYAN}[*] Closing session. Thank you for using ACDS-CLI!{CLR_RESET}\n")
            break


if __name__ == "__main__":
    main()