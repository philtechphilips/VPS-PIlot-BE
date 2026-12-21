"""The reverse proxy for domains (run by the privileged helper).

VPSPilot runs one Caddy container per server, `vpspilot-proxy`, on the
private `vpspilot` network (so it reaches apps as vp-<app>:<port>) and on
ports 80/443. Caddy obtains and renews certificates by itself.

Applying is always: render the whole Caddyfile from the desired state ->
validate it with Caddy -> swap it in -> reload; if the reload fails, the
previous file is restored. Only VPSPilot's own config is ever touched.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import ssl
import subprocess
import time
from collections.abc import Callable
from typing import Any

from vpspilot_agent.errors import Rejected

CONTAINER = "vpspilot-proxy"
IMAGE = "caddy:2-alpine"
NETWORK = "vpspilot"
DIR = os.environ.get("VPSPILOT_PROXY_DIR", "/var/lib/vpspilot-proxy")
# Ports can be moved for tests on machines where 80/443 are taken.
HTTP_PORT, HTTPS_PORT = (
    int(p) for p in os.environ.get("VPSPILOT_PROXY_PORTS", "80,443").split(",")
)

HOST_RE = re.compile(
    r"(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
)
# *.example.com: every name one level under example.com. Each name gets its
# own certificate the first time someone visits it (Caddy's on-demand TLS),
# so no DNS-provider credentials are needed for a wildcard certificate.
WILDCARD_RE = re.compile(r"\*\." + HOST_RE.pattern)
# Before fetching a certificate for a new name, Caddy asks the ask endpoint
# below; it passes the question to the app at this path (GET
# <path>?domain=<name>, 2xx = yes), so only names the app serves get one.
CHECK_PATH_RE = re.compile(r"/[A-Za-z0-9._~/-]{0,200}")
# Where the proxy answers Caddy's question, inside its own container only.
ASK_PORT = 5555
LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
# vp-<app>:<port> on the private network, or host:<port> for native apps
# (systemd) listening on the server itself.
UPSTREAM_RE = re.compile(r"(vp-[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?|host):\d{1,5}")
AUTH_USER_RE = re.compile(r"[A-Za-z0-9._@-]{1,64}")
BCRYPT_RE = re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}")


def _address(value: Any, what: str) -> str:
    """Another server's address (a server move forwards to it): a real
    unicast IP, never this machine or a link-local/cloud metadata one."""
    import ipaddress

    try:
        ip = ipaddress.ip_address(value if isinstance(value, str) else "")
    except ValueError:
        raise Rejected(f"invalid {what}") from None
    if (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    ):
        raise Rejected(f"invalid {what}")
    return str(ip)


def _hostport(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def _access(site: dict[str, Any]) -> dict[str, Any]:
    """Optional password (bcrypt hash) and IP allowlist for a site."""
    import ipaddress

    out: dict[str, Any] = {}
    auth = site.get("auth")
    if auth is not None:
        if (
            not isinstance(auth, dict)
            or not AUTH_USER_RE.fullmatch(str(auth.get("user", "")))
            or not BCRYPT_RE.fullmatch(str(auth.get("hash", "")))
        ):
            raise Rejected("invalid site password")
        out["auth"] = {"user": auth["user"], "hash": auth["hash"]}
    allow = site.get("allow")
    if allow:
        if not isinstance(allow, list) or len(allow) > 50:
            raise Rejected("invalid allowlist")
        try:
            out["allow"] = [str(ipaddress.ip_network(a, strict=False)) for a in allow]
        except (ValueError, TypeError):
            raise Rejected("invalid allowlist") from None
    return out


EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}")

Emit = Callable[[str, str], None]


def _run(cmd: list[str], timeout: int = 60) -> tuple[int, str]:
    try:
        done = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return 124, f"Timed out after {timeout}s"
    except OSError as error:
        return 127, str(error)
    return done.returncode, (done.stdout + done.stderr).strip()


def _sites(args: dict[str, Any]) -> list[dict[str, Any]]:
    sites = args.get("sites")
    if not isinstance(sites, list) or len(sites) > 500:
        raise Rejected("invalid sites")
    clean = []
    seen = set()
    for site in sites:
        if not isinstance(site, dict):
            raise Rejected("invalid site")
        host = site.get("host")
        wildcard = isinstance(host, str) and WILDCARD_RE.fullmatch(host) is not None
        if (
            not isinstance(host, str)
            or not (wildcard or HOST_RE.fullmatch(host))
            or host in seen
        ):
            raise Rejected(f"invalid host {host!r}")
        seen.add(host)
        tls = site.get("tls")
        if tls not in ("auto", "internal", "off"):
            raise Rejected("invalid tls mode")
        check = site.get("check")
        if check is not None and (
            not wildcard
            or not isinstance(check, str)
            or not CHECK_PATH_RE.fullmatch(check)
        ):
            raise Rejected("invalid check path")
        if wildcard and site.get("redirect_to") is not None:
            raise Rejected("a wildcard can't redirect")
        if site.get("redirect_to") is not None:
            target = site["redirect_to"]
            if not isinstance(target, str) or not HOST_RE.fullmatch(target):
                raise Rejected("invalid redirect")
            acme_to = site.get("acme_to")
            clean.append(
                {
                    "host": host,
                    "tls": tls,
                    "redirect_to": target,
                    **(
                        {"acme_to": _address(acme_to, "address")}
                        if acme_to is not None and tls == "auto"
                        else {}
                    ),
                }
            )
        elif site.get("forward_to") is not None:
            # Served by another server now (a server move, until DNS points
            # there): everything goes on to it, which checks access itself.
            clean.append(
                {
                    "host": host,
                    "tls": tls,
                    "forward_to": _address(site["forward_to"], "forward address"),
                }
            )
        else:
            upstream = site.get("upstream")
            if not isinstance(upstream, str) or not UPSTREAM_RE.fullmatch(upstream):
                raise Rejected("invalid upstream")
            acme_to = site.get("acme_to")
            clean.append(
                {
                    "host": host,
                    "tls": tls,
                    "upstream": upstream,
                    **({"check": check} if check else {}),
                    # The server it's moving to, which fetches its own
                    # certificate before DNS points there.
                    **(
                        {"acme_to": _address(acme_to, "address")}
                        if acme_to is not None and tls == "auto"
                        else {}
                    ),
                    **_access(site),
                }
            )
    return clean


def _trusted(args: dict[str, Any]) -> list[str]:
    """Servers that forward visitors here (a server move): the visitor's own
    address is taken from their X-Forwarded-For."""
    trusted = args.get("trusted") or []
    if not isinstance(trusted, list) or len(trusted) > 16:
        raise Rejected("invalid trusted proxies")
    return sorted({_address(ip, "trusted proxy") for ip in trusted})


def _dial(upstream: str, gateway: str | None) -> str:
    """vp-<app>:<port> as is; host:<port> through the private network's
    gateway, where native apps listen on the server itself."""
    if upstream.startswith("host:"):
        return f"{gateway or '172.17.0.1'}:{upstream[5:]}"
    return upstream


def _ask_site(
    sites: list[dict[str, Any]], named: list[str], gateway: str | None
) -> list[str]:
    """The endpoint Caddy asks before it fetches a certificate on demand
    (GET /?domain=<name>; 2xx = go ahead). Names with a site of their own
    (`named`) are always yes. One label under a wildcard's domain is passed to
    the app's check path, which says whether it serves that name; with no
    check path any such name is allowed. Everything else is refused, so a
    stranger can't make the proxy request certificates for names nobody
    serves."""
    lines = [f"http://:{ASK_PORT} {{", "\tbind 127.0.0.1"]
    if named:
        hosts = ", ".join(f'"{host}"' for host in named)
        lines += [
            f"\t@named expression `{{query.domain}} in [{hosts}]`",
            "\thandle @named {",
            "\t\trespond 200",
            "\t}",
        ]
    for number, site in enumerate(sites):
        base = re.escape(site["host"][2:]).replace("\\", "\\\\")
        lines.append(
            f"\t@wildcard{number} expression "
            f'`{{query.domain}}.matches("^{LABEL}\\\\.{base}$")`'
        )
        lines.append(f"\thandle @wildcard{number} {{")
        if site.get("check") and "upstream" in site:
            # The app sees the name as the Host, like a visitor's request.
            lines += [
                f"\t\trewrite * {site['check']}?domain={{query.domain}}",
                f"\t\treverse_proxy {_dial(site['upstream'], gateway)} {{",
                "\t\t\theader_up Host {query.domain}",
                "\t\t}",
            ]
        else:
            lines.append("\t\trespond 200")
        lines.append("\t}")
    lines += ["\thandle {", "\t\trespond 404", "\t}", "}", ""]
    return lines


def _challenges(host: str, to: str) -> list[str]:
    """Port 80 for a name whose certificate another server fetches: its
    Let's Encrypt challenges go there, everything else to HTTPS here."""
    return [
        f"http://{host} {{",
        "\thandle /.well-known/acme-challenge/* {",
        f"\t\treverse_proxy {_hostport(to, 80)}",
        "\t}",
        "\thandle {",
        "\t\tredir https://{host}{uri} permanent",
        "\t}",
        "}",
        "",
    ]


def _forward(site: dict[str, Any]) -> list[str]:
    """Pass a site's visitors on to the server it moved to, over HTTPS
    checked against that server's own certificate for the name."""
    ip = site["forward_to"]
    if site["tls"] == "off":
        return [
            f"\treverse_proxy {_hostport(ip, 80)} {{",
            "\t\theader_up Host {host}",
            "\t}",
        ]
    name = "{http.request.host}" if site["host"].startswith("*.") else site["host"]
    lines = [
        f"\treverse_proxy https://{_hostport(ip, 443)} {{",
        "\t\theader_up Host {host}",
        "\t\ttransport http {",
        f"\t\t\ttls_server_name {name}",
    ]
    if site["tls"] == "internal":
        # Its certificate is self-signed there too.
        lines.append("\t\t\ttls_insecure_skip_verify")
    return lines + ["\t\t}", "\t}"]


def render(
    sites: list[dict[str, Any]],
    email: str | None,
    gateway: str | None = None,
    trusted: list[str] | None = None,
) -> str:
    """The whole Caddyfile. Inputs are validated, so plain formatting is safe.
    `gateway` is the server's address on the private network (for host:);
    `trusted` are servers that forward visitors here."""
    on_demand = [
        s
        for s in sites
        if s["host"].startswith("*.")
        and s["tls"] == "auto"
        and ("upstream" in s or "forward_to" in s)
    ]
    # Caddy doesn't fetch a certificate of its own for a name a wildcard site
    # covers (app.example.com under *.example.com), and an on-demand wildcard
    # has no certificate to lend it. So those names are fetched on demand too,
    # and the ask endpoint always agrees to them.
    bases = {s["host"][2:] for s in on_demand}
    covered = {
        s["host"]
        for s in sites
        if not s["host"].startswith("*.")
        and s["tls"] == "auto"
        and s["host"].partition(".")[2] in bases
    }
    lines = ["# Managed by VPSPilot. Changes here are overwritten.", "{"]
    if email:
        lines.append(f"\temail {email}")
    if HTTP_PORT != 80 or HTTPS_PORT != 443:
        lines += [f"\thttp_port {HTTP_PORT}", f"\thttps_port {HTTPS_PORT}"]
    if on_demand:
        lines += [
            "\ton_demand_tls {",
            f"\t\task http://127.0.0.1:{ASK_PORT}/",
            "\t}",
        ]
    if trusted:
        lines += [
            "\tservers {",
            f"\t\ttrusted_proxies static {' '.join(trusted)}",
            "\t}",
        ]
    lines += ["}", ""]
    # Sites VPSPilot doesn't manage per app, e.g. the control plane itself
    # when this server hosts it (written by deploy/install.sh).
    lines += ["import /etc/caddy/extra/*.caddy", ""]
    if on_demand:
        lines += _ask_site(on_demand, sorted(covered), gateway)
    for site in sites:
        address = f"http://{site['host']}" if site["tls"] == "off" else site["host"]
        lines.append(f"{address} {{")
        if site["tls"] == "internal":
            lines.append("\ttls internal")
        elif site in on_demand or site["host"] in covered:
            # A certificate per name, fetched on its first visit (if the
            # ask endpoint agrees).
            lines += ["\ttls {", "\t\ton_demand", "\t}"]
        if "redirect_to" in site:
            scheme = "http" if site["tls"] == "off" else "https"
            lines.append(f"\tredir {scheme}://{site['redirect_to']}{{uri}} permanent")
        elif "forward_to" in site:
            # Logged too: the control plane finishes the move once nobody
            # reaches this server any more.
            lines += ["\tlog {", "\t\toutput stderr", "\t\tformat json", "\t}"]
            lines += _forward(site)
        else:
            # Access log (JSON on stderr, rotated by Docker) for request
            # metrics; Caddy redacts cookies and auth headers.
            lines += ["\tlog {", "\t\toutput stderr", "\t\tformat json", "\t}"]
            if site.get("allow"):
                # Everyone else gets a plain 403 before anything else runs.
                # Behind a forwarding server, the visitor's own address.
                matcher = "client_ip" if trusted else "remote_ip"
                lines.append(f"\t@blocked not {matcher} {' '.join(site['allow'])}")
                lines.append('\trespond @blocked "Forbidden" 403')
            if site.get("auth"):
                lines += [
                    "\tbasic_auth {",
                    f"\t\t{site['auth']['user']} {site['auth']['hash']}",
                    "\t}",
                ]
            lines.append("\tencode zstd gzip")
            upstream = _dial(site["upstream"], gateway)
            # While a deploy swaps containers, a failed dial is retried
            # (on the other container answering to the app's name).
            lines += [f"\treverse_proxy {upstream} {{", "\t\tlb_try_duration 5s", "\t}"]
        lines += ["}", ""]
        to = site.get("forward_to") or site.get("acme_to")
        if to and site["tls"] == "auto":
            lines += _challenges(site["host"], to)
    return "\n".join(lines)


def _running() -> bool:
    code, out = _run(["docker", "inspect", "-f", "{{.State.Running}}", CONTAINER], 15)
    return code == 0 and out.strip() == "true"


def _port_holder(port: int) -> str | None:
    """What holds a port, unless it's our own proxy."""
    code, out = _run(
        ["docker", "ps", "--filter", f"publish={port}", "--format", "{{.Names}}"], 15
    )
    names = [n for n in out.split() if n != CONTAINER] if code == 0 else []
    if names:
        return f"the container {names[0]}"
    if code == 0 and CONTAINER in out.split():
        return None
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("0.0.0.0", port))
    except OSError:
        return "another program (for example nginx or apache)"
    finally:
        probe.close()
    return None


def apply(args: dict[str, Any], emit: Emit) -> dict[str, Any]:
    sites = _sites(args)
    trusted = _trusted(args)
    email = args.get("email")
    if email is not None and (
        not isinstance(email, str) or not EMAIL_RE.fullmatch(email)
    ):
        raise Rejected("invalid email")
    if shutil.which("docker") is None:
        return {
            "exit_code": 1,
            "output": "",
            "error": "Docker isn't installed on this server",
        }
    os.makedirs(os.path.join(DIR, "extra"), mode=0o755, exist_ok=True)
    caddyfile = os.path.join(DIR, "Caddyfile")
    candidate = os.path.join(DIR, "Caddyfile.new")
    if _run(["docker", "network", "inspect", NETWORK], 15)[0] != 0:
        _run(["docker", "network", "create", NETWORK], 30)
    code, out = _run(
        [
            "docker",
            "network",
            "inspect",
            "-f",
            "{{range .IPAM.Config}}{{.Gateway}} {{end}}",
            NETWORK,
        ],
        15,
    )
    gateway = next(
        (g for g in out.split() if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", g)), None
    )
    with open(candidate, "w") as handle:
        handle.write(render(sites, email, gateway, trusted))
    os.chmod(candidate, 0o644)
    running = _running()
    if not running:
        for port in (HTTP_PORT, HTTPS_PORT):
            holder = _port_holder(port)
            if holder:
                os.unlink(candidate)
                return {
                    "exit_code": 1,
                    "output": "",
                    "error": f"Port {port} is already used by {holder}. VPSPilot's proxy needs ports {HTTP_PORT} and {HTTPS_PORT}; stop that service or move its sites first.",
                }
        emit("step", f"Pulling {IMAGE}")
        code, out = _run(["docker", "pull", IMAGE], 300)
        if code != 0:
            return {
                "exit_code": 1,
                "output": out[-2000:],
                "error": f"Couldn't pull {IMAGE}",
            }

    emit("step", "Validating the proxy configuration")
    if running:
        check = [
            "docker",
            "exec",
            CONTAINER,
            "caddy",
            "validate",
            "--config",
            "/etc/caddy/Caddyfile.new",
            "--adapter",
            "caddyfile",
        ]
    else:
        check = [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{DIR}:/etc/caddy:ro",
            IMAGE,
            "caddy",
            "validate",
            "--config",
            "/etc/caddy/Caddyfile.new",
            "--adapter",
            "caddyfile",
        ]
    code, out = _run(check, 60)
    if code != 0:
        os.unlink(candidate)
        lines = [
            ln for ln in out.splitlines() if "Error:" in ln or "error" in ln.lower()
        ]
        return {
            "exit_code": 1,
            "output": out[-4000:],
            "error": "The proxy configuration is invalid: "
            + (lines[-1] if lines else "caddy validate failed")[-300:],
        }

    previous = None
    if os.path.exists(caddyfile):
        with open(caddyfile) as handle:
            previous = handle.read()
    os.replace(candidate, caddyfile)

    if not running:
        emit("step", "Starting the proxy")
        _run(["docker", "rm", "-f", CONTAINER], 30)
        code, out = _run(
            [
                "docker", "run", "-d", "--name", CONTAINER,
                "--restart", "unless-stopped", "--network", NETWORK,
                "-p", f"{HTTP_PORT}:{HTTP_PORT}", "-p", f"{HTTPS_PORT}:{HTTPS_PORT}", "-p", f"{HTTPS_PORT}:{HTTPS_PORT}/udp",
                "-v", f"{DIR}:/etc/caddy:ro",
                "-v", "vpspilot-proxy-data:/data", "-v", "vpspilot-proxy-config:/config",
                "--label", "vpspilot.proxy=1",
                "--log-opt", "max-size=10m", "--log-opt", "max-file=3",
                IMAGE, "caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile",
            ],
            120,
        )  # fmt: skip
        if code != 0:
            return {
                "exit_code": 1,
                "output": out[-2000:],
                "error": "Couldn't start the proxy: " + out.splitlines()[-1][-300:]
                if out
                else "docker run failed",
            }
        time.sleep(2)
        if not _running():
            _, logs = _run(["docker", "logs", "--tail", "20", CONTAINER], 15)
            return {
                "exit_code": 1,
                "output": logs[-4000:],
                "error": "The proxy stopped right after starting",
            }
    else:
        emit("step", "Reloading the proxy")
        code, out = _run(
            [
                "docker",
                "exec",
                CONTAINER,
                "caddy",
                "reload",
                "--config",
                "/etc/caddy/Caddyfile",
                "--adapter",
                "caddyfile",
            ],
            60,
        )
        if code != 0:
            # Put the working config back.
            if previous is not None:
                with open(caddyfile, "w") as handle:
                    handle.write(previous)
                _run(
                    [
                        "docker",
                        "exec",
                        CONTAINER,
                        "caddy",
                        "reload",
                        "--config",
                        "/etc/caddy/Caddyfile",
                        "--adapter",
                        "caddyfile",
                    ],
                    60,
                )
            return {
                "exit_code": 1,
                "output": out[-4000:],
                "error": "The proxy rejected the new configuration; the previous one is back",
            }
    emit("step", f"Serving {len(sites)} site{'s' if len(sites) != 1 else ''}")
    return {"exit_code": 0, "output": ""}


def _certificate(host: str) -> dict[str, Any]:
    """What certificate the proxy presents for host (from the server itself)."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection(("127.0.0.1", HTTPS_PORT), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as error:
        return {"host": host, "ok": False, "error": str(error)[:200]}
    if not der:
        return {"host": host, "ok": False, "error": "No certificate"}
    try:
        done = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-noout", "-enddate", "-issuer", "-subject"],
            input=der, capture_output=True, timeout=10, check=False,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"host": host, "ok": False, "error": f"openssl unavailable: {error}"}
    info: dict[str, Any] = {"host": host, "ok": True}
    for line in done.stdout.decode(errors="replace").splitlines():
        key, _, value = line.partition("=")
        if key == "notAfter":
            info["not_after"] = value.strip()
        elif key == "issuer":
            match = re.search(r"O ?= ?([^,/]+)", value) or re.search(
                r"CN ?= ?([^,/]+)", value
            )
            info["issuer"] = (match.group(1) if match else value).strip()[:120]
        elif key == "subject":
            match = re.search(r"CN ?= ?([^,/]+)", value)
            info["subject"] = (match.group(1) if match else value).strip()[:200]
    return info


def status(args: dict[str, Any]) -> dict[str, Any]:
    hosts = args.get("hosts")
    if (
        not isinstance(hosts, list)
        or len(hosts) > 200
        or not all(isinstance(h, str) and HOST_RE.fullmatch(h) for h in hosts)
    ):
        raise Rejected("invalid hosts")
    import json

    body = {
        "running": _running(),
        "certificates": [_certificate(h) for h in hosts] if _running() else [],
    }
    return {"exit_code": 0, "output": json.dumps(body)}


DOCKER_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z")
MAX_ACCESS_LINES = 500_000  # per read; the rest is picked up next time
MAX_DURATIONS = 5_000  # per host and minute, for percentiles


def _percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(q * len(ordered)))]


def requests(args: dict[str, Any]) -> dict[str, Any]:
    """Request counts per site and minute from the proxy's access log, since
    `since` (a Docker log timestamp). Returns rows and the new cursor."""
    import json

    since = args.get("since")
    if not isinstance(since, str) or not DOCKER_TS_RE.fullmatch(since):
        raise Rejected("invalid since")
    if not _running():
        return {"exit_code": 0, "output": json.dumps({"until": since, "rows": []})}
    proc = subprocess.Popen(
        ["docker", "logs", "--timestamps", "--since", since, CONTAINER],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,  # Caddy logs to stderr
        text=True,
        errors="replace",
    )
    buckets: dict[tuple[str, int], dict[str, Any]] = {}
    cursor = since
    seen = 0
    assert proc.stderr is not None
    try:
        for line in proc.stderr:
            stamp, _, body = line.partition(" ")
            if stamp <= since or '"http.log.access' not in body:
                continue
            seen += 1
            if seen > MAX_ACCESS_LINES:
                break
            cursor = stamp
            try:
                entry = json.loads(body)
                host = str(entry["request"]["host"]).split(":")[0].lower()
                minute = int(float(entry["ts"])) // 60 * 60
                status_code = int(entry.get("status") or 0)
            except (ValueError, KeyError, TypeError):
                continue
            if not HOST_RE.fullmatch(host):
                continue
            row = buckets.setdefault(
                (host, minute),
                {"host": host, "minute": minute, "requests": 0, "s2xx": 0, "s3xx": 0,
                 "s4xx": 0, "s5xx": 0, "bytes": 0, "durations": []},
            )  # fmt: skip
            row["requests"] += 1
            klass = f"s{status_code // 100}xx"
            if klass in row:
                row[klass] += 1
            row["bytes"] += int(entry.get("size") or 0)
            if len(row["durations"]) < MAX_DURATIONS:
                row["durations"].append(float(entry.get("duration") or 0) * 1000)
    finally:
        proc.kill()
        proc.wait()
    rows = []
    for row in buckets.values():
        durations = row.pop("durations")
        row["p50_ms"] = round(_percentile(durations, 0.5), 2) if durations else 0
        row["p95_ms"] = round(_percentile(durations, 0.95), 2) if durations else 0
        rows.append(row)
    return {
        "exit_code": 0,
        "output": json.dumps({"until": cursor, "rows": rows[:2000]}),
    }


OPERATIONS = {"proxy.status": status, "proxy.requests": requests}
STREAMING = {"proxy.apply": apply}
