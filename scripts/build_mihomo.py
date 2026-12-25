#!/usr/bin/env python3
"""Convert Shadowrocket rule lists (rules/*.list) into Mihomo classical YAML rule-providers.

Usage:
    python3 scripts/build_mihomo.py          # Generate mihomo/rules/*.yaml and validate
    python3 scripts/build_mihomo.py --check  # Validate only; fail if mihomo/rules/*.yaml is out of sync
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "rules"
MIHOMO_DIR = REPO_ROOT / "mihomo"
MIHOMO_RULES_DIR = MIHOMO_DIR / "rules"
TEMPLATE_CONFIG = MIHOMO_DIR / "nodnsleak.yaml"
LOCAL_CONFIG = MIHOMO_DIR / "nodnsleak.local.yaml"
ENV_FILE = REPO_ROOT / ".env"
SUBSCRIPTION_PLACEHOLDER = "YOUR_SUBSCRIPTION_URL"
SUBSCRIPTION_URL_LINE_RE = re.compile(
    rf'^(\s*url:\s*["\']?){re.escape(SUBSCRIPTION_PLACEHOLDER)}(["\']?\s*)$',
    re.MULTILINE,
)

SUPPORTED_SHADOWROCKET_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
    "GEOIP",
    "USER-AGENT",
    "PROCESS-NAME",
    "DST-PORT",
    "SRC-PORT",
    "SRC-IP-CIDR",
}

MIHOMO_UNSUPPORTED_TYPES = {"USER-AGENT"}
NO_RESOLVE_REQUIRED_TYPES = {"IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP"}

# Map Shadowrocket USER-AGENT patterns to equivalent macOS Mihomo PROCESS-NAME rules
# so Mihomo classical rule-providers stay single-sourced from rules/*.list.
USER_AGENT_TO_PROCESS_NAME: dict[str, tuple[str, ...]] = {
    "com.apple.trustd*": ("trustd",),
    "locationd*": ("locationd",),
    "geod*": ("com.apple.geod",),
    "*findmyiphone?": ("findmydeviced",),
    "findmyiphone*": ("findmydeviced",),
    "*com.apple.mobileme.fmip1": ("findmydeviced",),
    "fmdclient*": ("findmydeviced",),
    "fmfd*": ("findmylocateagent",),
    "findmyfriends*": ("findmylocateagent",),
    "fmflocatord*": ("findmylocateagent",),
}


def convert_list_file(src: Path) -> tuple[str, dict[str, int], list[str]]:
    """Parse a Shadowrocket .list file and return (yaml_content, stats, errors)."""
    errors: list[str] = []
    stats = {
        "total_in": 0,
        "written": 0,
        "converted_ua": 0,
        "dropped_ua": 0,
        "upgraded_ipv6": 0,
        "deduped": 0,
    }
    seen: set[str] = set()
    rules: list[str] = []

    for lineno, raw_line in enumerate(src.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue

        # Strip inline comments if any
        if " #" in line:
            line = line.split(" #", 1)[0].strip()

        parts = [p.strip() for p in line.split(",")]
        rule_type = parts[0].upper()

        if rule_type not in SUPPORTED_SHADOWROCKET_TYPES:
            errors.append(f"{src.name}:{lineno}: unknown rule type '{parts[0]}'")
            continue
        if len(parts) < 2 or not parts[1]:
            errors.append(f"{src.name}:{lineno}: missing rule value in '{line}'")
            continue

        stats["total_in"] += 1

        if rule_type in MIHOMO_UNSUPPORTED_TYPES:
            mapped_procs = USER_AGENT_TO_PROCESS_NAME.get(parts[1].lower())
            if not mapped_procs:
                stats["dropped_ua"] += 1
                continue
            stats["converted_ua"] += 1
            for proc in mapped_procs:
                normalized = f"PROCESS-NAME,{proc}"
                if normalized in seen:
                    stats["deduped"] += 1
                    continue
                seen.add(normalized)
                rules.append(normalized)
            continue

        value = parts[1]
        extras = [p.lower() for p in parts[2:] if p]

        # Validate IP/CIDR and auto-upgrade IPv6 tagged as IP-CIDR -> IP-CIDR6
        if rule_type in {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"}:
            try:
                net = ipaddress.ip_network(value, strict=False)
            except ValueError as exc:
                errors.append(f"{src.name}:{lineno}: invalid CIDR '{value}': {exc}")
                continue
            if rule_type == "IP-CIDR" and net.version == 6:
                rule_type = "IP-CIDR6"
                stats["upgraded_ipv6"] += 1
            elif rule_type == "IP-CIDR6" and net.version == 4:
                errors.append(f"{src.name}:{lineno}: IPv4 address tagged as IP-CIDR6: '{value}'")
                continue

        if rule_type == "IP-ASN" and not value.isdigit():
            errors.append(f"{src.name}:{lineno}: invalid ASN '{value}'")
            continue

        if rule_type in NO_RESOLVE_REQUIRED_TYPES and "no-resolve" not in extras:
            errors.append(f"{src.name}:{lineno}: missing 'no-resolve' on {rule_type} rule '{line}'")
            continue

        normalized = ",".join([rule_type, value, *extras])
        if normalized in seen:
            stats["deduped"] += 1
            continue

        seen.add(normalized)
        rules.append(normalized)

    stats["written"] = len(rules)

    header = [
        f"# Auto-generated from rules/{src.name} by scripts/build_mihomo.py",
        "# Do not edit by hand; edit rules/*.list and re-run build_mihomo.py.",
        "payload:",
    ]
    body = [f"  - '{r}'" for r in rules]
    content = "\n".join(header + body) + "\n"
    return content, stats, errors


def load_dotenv(path: Path) -> dict[str, str]:
    """Parse simple KEY=VALUE pairs from a .env file without external dependencies."""
    env: dict[str, str] = {}
    if not path.exists():
        return env
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        env[key] = value
    return env


def check_template_config() -> list[str]:
    """Verify mihomo/nodnsleak.yaml keeps its placeholder URL and avoids known syntax traps."""
    errors: list[str] = []
    if not TEMPLATE_CONFIG.exists():
        return [f"{TEMPLATE_CONFIG.relative_to(REPO_ROOT)}: template config not found"]

    text = TEMPLATE_CONFIG.read_text(encoding="utf-8")
    if not SUBSCRIPTION_URL_LINE_RE.search(text):
        errors.append(
            f"{TEMPLATE_CONFIG.relative_to(REPO_ROOT)}: missing 'url: \"{SUBSCRIPTION_PLACEHOLDER}\"' placeholder "
            "(do not put real subscription URLs in the tracked template; use .env instead)"
        )

    # Guard against removed Mihomo top-level options and nameserver-policy syntax traps
    in_policy = False
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if raw.startswith("global-client-fingerprint:"):
            errors.append(
                f"{TEMPLATE_CONFIG.relative_to(REPO_ROOT)}:{lineno}: 'global-client-fingerprint' "
                "was removed in Mihomo; set 'client-fingerprint' per proxy or remove it"
            )
        if stripped == "nameserver-policy:":
            in_policy = True
            continue
        if in_policy:
            if raw and not raw.startswith(" ") and not stripped.startswith("#"):
                in_policy = False
            elif stripped.startswith('"') and "," in stripped.split(":", 1)[0]:
                errors.append(
                    f"{TEMPLATE_CONFIG.relative_to(REPO_ROOT)}:{lineno}: comma in nameserver-policy key "
                    f"({stripped.split(':', 1)[0]}); split each geosite/domain into its own key"
                )
    return errors


def _strip_yaml_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        return value[1:-1]
    return value


def extract_airport_bundle(yaml_text: str) -> tuple[list[str], list[tuple[str, str]], list[str]]:
    """Extract DoH nameservers, top-level hosts mappings, and raw proxies lines from an airport Clash YAML."""
    doh_urls: list[str] = []
    hosts: list[tuple[str, str]] = []
    proxy_lines: list[str] = []
    seen_doh: set[str] = set()
    seen_hosts: set[str] = set()

    section: str | None = None
    in_dns_nameserver = False
    ns_indent = 0

    for raw_line in yaml_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            in_dns_nameserver = False
            key_part = stripped.split(":", 1)[0].strip()
            rest = stripped.split(":", 1)[1].strip() if ":" in stripped else ""
            if key_part == "dns":
                section = "dns"
            elif key_part == "proxies":
                section = "proxies"
            elif key_part == "hosts":
                section = "hosts"
                if rest.startswith("{") and rest.endswith("}"):
                    for item in rest[1:-1].split(","):
                        if ":" not in item:
                            continue
                        k, v = item.split(":", 1)
                        host = _strip_yaml_quotes(k)
                        target = _strip_yaml_quotes(v)
                        if host and target and host.lower() != "localhost" and host not in seen_hosts:
                            seen_hosts.add(host)
                            hosts.append((host, target))
            else:
                section = None
            continue

        if section == "dns":
            if in_dns_nameserver:
                if indent <= ns_indent and not stripped.startswith("-"):
                    in_dns_nameserver = False
                elif stripped.startswith("-"):
                    val = _strip_yaml_quotes(stripped[1:].split(" #", 1)[0].strip())
                    if val.startswith("https://") and val not in seen_doh:
                        seen_doh.add(val)
                        doh_urls.append(val)
                    continue

            if stripped.startswith("nameserver:") or stripped.startswith("proxy-server-nameserver:"):
                rest = stripped.split(":", 1)[1].split(" #", 1)[0].strip()
                if rest.startswith("[") and rest.endswith("]"):
                    for item in rest[1:-1].split(","):
                        val = _strip_yaml_quotes(item)
                        if val.startswith("https://") and val not in seen_doh:
                            seen_doh.add(val)
                            doh_urls.append(val)
                else:
                    in_dns_nameserver = True
                    ns_indent = indent

        elif section == "proxies":
            proxy_lines.append(raw_line)

        elif section == "hosts":
            if ":" not in stripped or stripped.startswith("-"):
                continue
            k, v = stripped.split(":", 1)
            host = _strip_yaml_quotes(k)
            target = _strip_yaml_quotes(v.split(" #", 1)[0])
            if host and target and host.lower() != "localhost" and host not in seen_hosts:
                seen_hosts.add(host)
                hosts.append((host, target))

    return doh_urls, hosts, proxy_lines


def resolve_proxy_host_aliases(proxy_lines: list[str], hosts: list[tuple[str, str]]) -> tuple[list[str], int]:
    """Expand domain-to-domain hosts aliases directly into proxy server fields.

    Mihomo and Concord only expand domain-to-domain `hosts` aliases inside the local DNS listener
    (`dns.listen`), not in direct `proxy-server-nameserver` lookups. Rewriting `server` to the
    aliased domain (while preserving `sni`) lets `proxy-server-nameserver` resolve the exact
    personalized entry IP directly without bouncing through `dns.listen` or routing normal DNS
    through the airport's DoH.
    """
    alias_map: dict[str, str] = {}
    for host, target in hosts:
        # Only follow domain-to-domain aliases (skip literal IP targets)
        try:
            ipaddress.ip_address(target)
        except ValueError:
            alias_map[host.lower()] = target

    if not alias_map:
        return proxy_lines, 0

    server_re = re.compile(r'(\bserver:\s*)(["\']?)([^,\s}"\']+)(["\']?)')
    rewritten_count = 0

    def _replace_server(match: re.Match[str]) -> str:
        nonlocal rewritten_count
        prefix, q1, host_val, q2 = match.groups()
        target = alias_map.get(host_val.lower())
        if not target:
            return match.group(0)
        # Follow chained aliases safely
        seen = {host_val.lower()}
        while target.lower() in alias_map and target.lower() not in seen:
            seen.add(target.lower())
            target = alias_map[target.lower()]
        rewritten_count += 1
        return f"{prefix}{q1}{target}{q2}"

    resolved_lines = [server_re.sub(_replace_server, line) for line in proxy_lines]
    return resolved_lines, rewritten_count


FETCH_USER_AGENTS = (
    "FlClash/v0.9.6",
    "clash-verge/v2.2.0",
    "mihomo/1.19.0",
    "clash.meta",
    "Clash/1.18.0",
)


def _fetch_subscription_text(sub_url: str, user_agent: str) -> tuple[str | None, str | None]:
    """Fetch subscription text via urllib, falling back to system curl (handles macOS SSL certs)."""
    req = urllib.request.Request(sub_url, headers={"User-Agent": user_agent})
    urllib_err: str | None = None
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.read().decode("utf-8", errors="replace"), None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        urllib_err = str(exc)

    try:
        proc = subprocess.run(
            ["curl", "-fsSL", "--max-time", "15", "-A", user_agent, sub_url],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            return proc.stdout, None
        curl_err = proc.stderr.strip() or f"curl exited {proc.returncode}"
        return None, f"urllib: {urllib_err}; curl: {curl_err}"
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"urllib: {urllib_err}; curl: {exc}"


def load_airport_yaml(sub_url: str, airport_file: Path | None, allow_fetch: bool) -> tuple[str | None, str]:
    """Load raw airport YAML from a local file or by fetching SUBSCRIPTION_URL."""
    if airport_file is not None:
        if not airport_file.exists():
            print(f"WARN  airport YAML not found: {airport_file}", file=sys.stderr)
            return None, ""
        return airport_file.read_text(encoding="utf-8"), str(airport_file)

    if not allow_fetch or not sub_url or sub_url == SUBSCRIPTION_PLACEHOLDER:
        return None, ""

    best_text: str | None = None
    best_label = ""
    best_score = (0, 0, 0)
    last_text: str | None = None
    last_err: str | None = None

    for ua in FETCH_USER_AGENTS:
        text, err = _fetch_subscription_text(sub_url, ua)
        if text is None:
            last_err = err
            continue
        last_text = text
        doh_urls, hosts, proxy_lines = extract_airport_bundle(text)
        score = (1 if doh_urls else 0, 1 if hosts else 0, 1 if proxy_lines else 0)
        if score > best_score:
            best_score = score
            best_text = text
            best_label = f"SUBSCRIPTION_URL ({ua})"
        if score == (1, 1, 1):
            return text, f"SUBSCRIPTION_URL ({ua})"

    if best_text is not None:
        return best_text, best_label

    if last_text is not None:
        print(
            "WARN  fetched SUBSCRIPTION_URL, but it did not contain Clash proxies/dns/hosts; "
            "pass --airport-yaml /path/to/SS-ID.yaml or set AIRPORT_CONFIG_FILE in .env",
            file=sys.stderr,
        )
        return last_text, "SUBSCRIPTION_URL"

    print(
        f"WARN  could not fetch SUBSCRIPTION_URL to sync airport config ({last_err}); "
        "pass --airport-yaml /path/to/SS-ID.yaml or set AIRPORT_CONFIG_FILE in .env to sync offline",
        file=sys.stderr,
    )
    return None, ""


def inject_proxy_server_nameserver(config_text: str, doh_urls: list[str]) -> str:
    """Replace dns.proxy-server-nameserver items with airport personalized DoH URLs."""
    if not doh_urls:
        return config_text

    lines = config_text.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    replaced = False
    while i < len(lines):
        line = lines[i]
        if not replaced and line.strip() == "proxy-server-nameserver:":
            indent = len(line) - len(line.lstrip(" "))
            item_indent = " " * (indent + 2)
            out.append(line)
            i += 1
            while i < len(lines):
                nxt = lines[i]
                nxt_stripped = nxt.strip()
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_stripped.startswith("-") and nxt_indent >= indent:
                    i += 1
                else:
                    break
            for url in doh_urls:
                out.append(f"{item_indent}- {url}\n")
            replaced = True
            continue
        out.append(line)
        i += 1
    return "".join(out)


def inject_hosts(config_text: str, hosts: list[tuple[str, str]]) -> str:
    """Append airport hosts entries under the top-level hosts: block."""
    if not hosts:
        return config_text

    lines = config_text.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    injected = False
    while i < len(lines):
        line = lines[i]
        if not injected and line.startswith("hosts:"):
            out.append(line)
            i += 1
            existing_keys: set[str] = set()
            while i < len(lines):
                nxt = lines[i]
                if nxt.strip() == "" or (not nxt.startswith(" ") and not nxt.startswith("#")):
                    break
                if ":" in nxt and not nxt.strip().startswith("#"):
                    existing_keys.add(_strip_yaml_quotes(nxt.split(":", 1)[0]))
                out.append(nxt)
                i += 1
            for host, target in hosts:
                if host not in existing_keys:
                    out.append(f"  {host}: {target}\n")
            injected = True
            continue
        out.append(line)
        i += 1
    return "".join(out)


def replace_provider_with_inline_proxies(config_text: str, proxy_lines: list[str]) -> str:
    """Replace proxy-providers: with inline proxies: and switch `use: [Airport]` to `include-all-proxies: true`."""
    if not proxy_lines:
        return config_text

    lines = config_text.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    replaced_providers = False
    while i < len(lines):
        line = lines[i]
        if not replaced_providers and line.startswith("proxy-providers:"):
            out.append("proxies:\n")
            for p_line in proxy_lines:
                out.append(f"{p_line.rstrip()}\n")
            i += 1
            while i < len(lines):
                nxt = lines[i]
                if nxt.strip() != "" and not nxt.startswith(" ") and not nxt.startswith("#"):
                    break
                if nxt.startswith("# ==="):
                    break
                i += 1
            out.append("\n")
            replaced_providers = True
            continue
        out.append(line)
        i += 1

    merged = "".join(out)
    # Replace `use:\n    - Airport` blocks in proxy-groups and _fallback_base with `include-all-proxies: true`
    merged = re.sub(
        r"^([ ]+)use:\n\1  - Airport\n",
        r"\1include-all-proxies: true\n",
        merged,
        flags=re.MULTILINE,
    )
    return merged


def render_local_config(airport_yaml_arg: str | None = None, allow_fetch: bool = True) -> None:
    """Render gitignored mihomo/nodnsleak.local.yaml from mihomo/nodnsleak.yaml + airport YAML / .env."""
    env = load_dotenv(ENV_FILE)
    sub_url = env.get("SUBSCRIPTION_URL", "").strip()
    airport_path_str = airport_yaml_arg or env.get("AIRPORT_CONFIG_FILE", "").strip()
    airport_file = Path(airport_path_str).expanduser() if airport_path_str else None

    if airport_file is None and (not sub_url or sub_url == SUBSCRIPTION_PLACEHOLDER):
        print(
            f"SKIP  {LOCAL_CONFIG.relative_to(REPO_ROOT)}: "
            "set SUBSCRIPTION_URL in .env or pass --airport-yaml /path/to/SS-ID.yaml"
        )
        return

    airport_text, source_label = load_airport_yaml(sub_url, airport_file, allow_fetch=allow_fetch)

    doh_urls: list[str] = []
    airport_hosts: list[tuple[str, str]] = []
    proxy_lines: list[str] = []
    rewritten_servers = 0
    if airport_text:
        doh_urls, airport_hosts, proxy_lines = extract_airport_bundle(airport_text)
        proxy_lines, rewritten_servers = resolve_proxy_host_aliases(proxy_lines, airport_hosts)

    template = TEMPLATE_CONFIG.read_text(encoding="utf-8")
    rendered = template
    if proxy_lines:
        rendered = replace_provider_with_inline_proxies(rendered, proxy_lines)
    elif sub_url and sub_url != SUBSCRIPTION_PLACEHOLDER:
        rendered = SUBSCRIPTION_URL_LINE_RE.sub(lambda m: f"{m.group(1)}{sub_url}{m.group(2)}", rendered)

    if doh_urls:
        rendered = inject_proxy_server_nameserver(rendered, doh_urls)
    if airport_hosts:
        rendered = inject_hosts(rendered, airport_hosts)

    banner = "# Auto-generated local config from mihomo/nodnsleak.yaml + airport config (gitignored)\n"
    LOCAL_CONFIG.write_text(banner + rendered, encoding="utf-8")

    details: list[str] = []
    if proxy_lines:
        details.append(
            f"inlined {len(proxy_lines)} proxies ({rewritten_servers} server aliases resolved) from {source_label}"
        )
    else:
        details.append("injected SUBSCRIPTION_URL from .env")
    if doh_urls or airport_hosts:
        details.append(f"synced {len(doh_urls)} DoH + {len(airport_hosts)} hosts")
    else:
        details.append("WARNING: 0 airport DoH/hosts synced (use --airport-yaml /path/to/SS-ID.yaml)")
    print(f"BUILT {LOCAL_CONFIG.relative_to(REPO_ROOT)}: {', '.join(details)}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build and validate Mihomo rule-providers from rules/*.list")
    parser.add_argument("--check", action="store_true", help="Validate without writing; fail if out of sync")
    parser.add_argument(
        "--airport-yaml",
        help="Path to a locally downloaded airport YAML to extract personalized DoH and hosts offline",
    )
    parser.add_argument(
        "--no-fetch",
        action="store_true",
        help="Do not fetch SUBSCRIPTION_URL when rendering nodnsleak.local.yaml",
    )
    args = parser.parse_args()

    list_files = sorted(RULES_DIR.glob("*.list"))
    if not list_files:
        print(f"ERROR: no *.list files found in {RULES_DIR}", file=sys.stderr)
        return 1

    all_errors: list[str] = []
    expected_outputs: set[Path] = set()

    if not args.check:
        MIHOMO_RULES_DIR.mkdir(parents=True, exist_ok=True)

    for src in list_files:
        dest = MIHOMO_RULES_DIR / f"{src.stem}.yaml"
        expected_outputs.add(dest)
        content, stats, errors = convert_list_file(src)
        all_errors.extend(errors)

        if errors:
            continue

        if args.check:
            if not dest.exists():
                all_errors.append(f"{dest.relative_to(REPO_ROOT)}: missing generated file (run build_mihomo.py)")
            elif dest.read_text(encoding="utf-8") != content:
                all_errors.append(f"{dest.relative_to(REPO_ROOT)}: out of sync with rules/{src.name} (run build_mihomo.py)")
        else:
            dest.write_text(content, encoding="utf-8")

        print(
            f"{'CHECK' if args.check else 'BUILT'} {dest.relative_to(REPO_ROOT)}: "
            f"{stats['written']} rules "
            f"(in={stats['total_in']}, converted_ua={stats['converted_ua']}, "
            f"dropped_ua={stats['dropped_ua']}, "
            f"upgraded_ipv6={stats['upgraded_ipv6']}, deduped={stats['deduped']})"
        )

    # Check for stale generated files in mihomo/rules/
    if MIHOMO_RULES_DIR.exists():
        for existing in sorted(MIHOMO_RULES_DIR.glob("*.yaml")):
            if existing not in expected_outputs:
                all_errors.append(f"{existing.relative_to(REPO_ROOT)}: stale generated file with no matching rules/*.list")

    all_errors.extend(check_template_config())

    if all_errors:
        print("\nValidation failed:", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    if not args.check:
        render_local_config(airport_yaml_arg=args.airport_yaml, allow_fetch=not args.no_fetch)

    print("\nAll rules and template config validated successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
