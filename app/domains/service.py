"""Domains: hostnames served by each server's VPSPilot proxy (Caddy).

The control plane holds the desired state; every change re-applies the
server's whole proxy config (validated by Caddy before reload). DNS is
checked from here; certificates are read from the server by the agent.
"""

import re
import secrets
import socket
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.apps.models import Application
from app.core.security import new_id
from app.domains.models import Domain
from app.jobs import service as jobs
from app.jobs.models import Job
from app.servers.models import Server
from app.users.models import Role, User

HOST_RE = re.compile(
    r"(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
)
# On a wildcard (*.example.com), the proxy asks the app at this path before it
# fetches a certificate for a new name: GET <path>?domain=<name>, 2xx = yes.
CHECK_PATH_RE = re.compile(r"/[A-Za-z0-9._~/-]{0,200}")
# The first agent that can serve one; older agents refuse the whole proxy
# config if it has a wildcard in it.
WILDCARD_AGENT = (1, 1, 9)
STATUS_EVERY = timedelta(hours=6)
_dns_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="dns")


class DomainError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _now() -> datetime:
    return datetime.now(UTC)


def is_wildcard(hostname: str) -> bool:
    """*.example.com: every name one level under example.com."""
    return hostname.startswith("*.")


def normalise(hostname: str) -> str:
    host = hostname.strip().lower().rstrip(".")
    if host.startswith(("http://", "https://")) or "/" in host:
        raise DomainError(422, "Enter just the hostname, like shop.example.com")
    if is_wildcard(host):
        if not HOST_RE.fullmatch(host[2:]):
            raise DomainError(422, "Enter a wildcard like *.example.com")
        return host
    if not HOST_RE.fullmatch(host):
        raise DomainError(422, "That isn't a valid hostname")
    return host


def _agent_version(server: Server | None) -> tuple[int, ...]:
    try:
        return tuple(int(p) for p in (server.agent_version or "0").split(".")[:3])
    except (AttributeError, ValueError):
        return (0,)


def normalise_check_path(host: str, path: str | None) -> str | None:
    path = (path or "").strip()
    if not path:
        return None
    if not is_wildcard(host):
        raise DomainError(422, "Only a wildcard domain asks the app first")
    if not CHECK_PATH_RE.fullmatch(path):
        raise DomainError(422, "Enter a path on the app, like /tls/allowed")
    return path


def list_domains(db: Session, application_id: str | None = None) -> list[Domain]:
    # Wildcards last, so an app's first domain is one you can open.
    query = select(Domain).order_by(Domain.hostname.startswith("*."), Domain.hostname)
    if application_id:
        query = query.where(Domain.application_id == application_id)
    return list(db.scalars(query))


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------


def _resolve(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def check_dns(db: Session, domain: Domain) -> None:
    server = db.get(Server, domain.server_id)
    # A wildcard is checked through a made-up name under it, which only a
    # wildcard DNS record answers.
    name = (
        f"vpspilot-{secrets.token_hex(4)}.{domain.hostname[2:]}"
        if is_wildcard(domain.hostname)
        else domain.hostname
    )
    try:
        addresses = _dns_pool.submit(_resolve, name).result(timeout=4)
    except (OSError, FutureTimeout):
        addresses = []
    server_ips = set((server.ip_addresses or []) if server else [])
    public = set((domain.meta or {}).get("public_ips") or [])
    domain.dns_addresses = addresses
    domain.dns_status = (
        "missing"
        if not addresses
        else "ok"
        if set(addresses) & (server_ips | public)
        else "elsewhere"
    )
    domain.dns_checked_at = _now()


# ---------------------------------------------------------------------------
# Desired state -> proxy.apply
# ---------------------------------------------------------------------------


def _acme_email(db: Session) -> str | None:
    owner = db.scalar(select(User).where(User.role == Role.ADMIN).order_by(User.id))
    return (
        owner.email
        if owner and "@" in owner.email and not owner.email.endswith("@example.com")
        else None
    )


def desired_sites(db: Session, server_id: str) -> list[dict[str, Any]]:
    from app.apps import moves
    from app.servers import moving

    sites = []
    # A whole server moving here or away (see servers.moving).
    changes = moving.proxy_changes(db, server_id)
    here = list(
        db.scalars(
            select(Domain)
            .where(Domain.server_id == server_id)
            .order_by(Domain.hostname)
        )
    )
    # An app moving here serves its domains on both servers until DNS moves.
    known = {d.id for d in here}
    here += [d for d in moves.moving_domains(db, server_id) if d.id not in known]
    ports: dict[str, int | None] = {}
    for d, port in changes["add"]:
        if d.id not in known:
            here.append(d)
            known.add(d.id)
            ports[d.id] = port
    # The old server passes the new one's certificate checks on.
    acme = {"acme_to": changes["acme_to"]} if changes["acme_to"] else {}
    for d in here:
        certs = acme if d.tls_mode == "auto" and not is_wildcard(d.hostname) else {}
        if d.redirect_to:
            sites.append(
                {
                    "host": d.hostname,
                    "tls": d.tls_mode,
                    "redirect_to": d.redirect_to,
                    **certs,
                }
            )
            continue
        app = db.get(Application, d.application_id) if d.application_id else None
        if app is None:
            continue
        check = (d.meta or {}).get("check_path")
        sites.append(
            {
                "host": d.hostname,
                "tls": d.tls_mode,
                # Native apps listen on the server itself, on their public port.
                "upstream": f"host:{ports.get(d.id) or app.host_port}"
                if app.runtime == "systemd"
                else f"vp-{app.name}:{app.container_port}",
                **({"check": check} if check and is_wildcard(d.hostname) else {}),
                **{k: v for k, v in (d.access or {}).items() if v},
                **certs,
            }
        )
    # Moved away: visitors whose DNS still points here are passed on.
    taken = {s["host"] for s in sites}
    for d, address in changes["forward"]:
        if d.hostname not in taken:
            sites.append({"host": d.hostname, "tls": d.tls_mode, "forward_to": address})
    return sites


def trusted_proxies(db: Session, server_id: str) -> list[str]:
    from app.servers import moving

    return moving.proxy_changes(db, server_id)["trusted"]


def apply(
    db: Session, server_id: str, actor: str, label: str, request=None
) -> Job | None:
    """Send the server's full domain list to its proxy."""
    server = db.get(Server, server_id)
    if server is None or server.enrolled_at is None or server.revoked_at is not None:
        return None
    payload: dict[str, Any] = {"sites": desired_sites(db, server_id)}
    trusted = trusted_proxies(db, server_id)
    if trusted:
        payload["trusted"] = trusted
    email = _acme_email(db)
    if email:
        payload["email"] = email
    try:
        job, _ = jobs.create(
            db, server, "proxy.apply", payload, actor, label, request=request
        )
    except jobs.JobError as error:
        raise DomainError(error.status_code, error.detail) from None
    for d in db.scalars(select(Domain).where(Domain.server_id == server_id)):
        d.apply_job_id = job.id
        if d.status != "active":
            d.status = "pending"
    db.commit()
    return job


def create(
    db: Session, data: dict[str, Any], actor: str, label: str, request=None
) -> list[Domain]:
    host = normalise(data["hostname"])
    check_path = normalise_check_path(host, data.get("check_path"))
    if is_wildcard(host) and data.get("redirect_www"):
        raise DomainError(422, "A wildcard already covers www")
    if db.scalar(select(Domain).where(Domain.hostname == host)):
        raise DomainError(409, f"{host} is already added")
    app = db.get(Application, data["application_id"])
    if app is None:
        raise DomainError(404, "Application not found")
    server = db.get(Server, app.server_id)
    if is_wildcard(host) and _agent_version(server) < WILDCARD_AGENT:
        raise DomainError(
            409,
            f"Upgrade the agent on {server.name if server else 'this server'} "
            f"to {'.'.join(map(str, WILDCARD_AGENT))} or later first; older "
            "agents can't serve a wildcard",
        )
    created = []
    domain = Domain(
        id=new_id(),
        hostname=host,
        server_id=app.server_id,
        application_id=app.id,
        tls_mode=data.get("tls_mode") or "auto",
        status="pending",
        meta={"check_path": check_path} if check_path else {},
        created_by=label[:64],
        created_at=_now(),
    )
    db.add(domain)
    created.append(domain)
    if data.get("redirect_www"):
        www = host[4:] if host.startswith("www.") else f"www.{host}"
        if not db.scalar(select(Domain).where(Domain.hostname == www)):
            # www.example.com -> example.com (or the other way round).
            created.append(
                Domain(
                    id=new_id(),
                    hostname=www,
                    server_id=app.server_id,
                    application_id=app.id,
                    redirect_to=host,
                    tls_mode=domain.tls_mode,
                    status="pending",
                    created_by=label[:64],
                    created_at=_now(),
                )
            )
            db.add(created[-1])
    db.flush()
    for d in created:
        check_dns(db, d)
    apply(db, app.server_id, actor, label, request)
    return created


def update(
    db: Session,
    domain: Domain,
    tls_mode: str | None,
    actor: str,
    label: str,
    request=None,
    check_path: str | None = None,
    set_check_path: bool = False,
) -> Domain:
    """Change how a domain is served; `set_check_path` with an empty path
    stops a wildcard asking the app first."""
    if tls_mode:
        domain.tls_mode = tls_mode
    if set_check_path:
        path = normalise_check_path(domain.hostname, check_path)
        meta = {k: v for k, v in (domain.meta or {}).items() if k != "check_path"}
        domain.meta = {**meta, "check_path": path} if path else meta
    db.flush()
    apply(db, domain.server_id, actor, label, request)
    return domain


def set_access(
    db: Session,
    domain: Domain,
    data: dict[str, Any],
    actor: str,
    label: str,
    request=None,
) -> Domain:
    """Password-protect a site and/or limit it to some IP addresses."""
    import ipaddress

    import bcrypt

    if domain.redirect_to:
        raise DomainError(422, "Protect the domain it redirects to instead")
    access = dict(domain.access or {})
    if "password" in data:
        if data["password"] is None:
            access.pop("auth", None)
        else:
            hashed = bcrypt.hashpw(data["password"].encode(), bcrypt.gensalt(12))
            access["auth"] = {"user": data["user"], "hash": hashed.decode()}
    if data.get("allow") is not None:
        try:
            nets = [str(ipaddress.ip_network(a, strict=False)) for a in data["allow"]]
        except ValueError as error:
            raise DomainError(422, f"Not an IP address or range: {error}") from None
        access["allow"] = list(dict.fromkeys(nets))
    domain.access = access
    db.commit()
    apply(db, domain.server_id, actor, label, request)
    return domain


def remove(db: Session, domain: Domain, actor: str, label: str, request=None) -> None:
    server_id = domain.server_id
    # Redirects to it go too.
    for other in db.scalars(
        select(Domain).where(Domain.redirect_to == domain.hostname)
    ):
        db.delete(other)
    db.delete(domain)
    db.flush()
    apply(db, server_id, actor, label, request)


def check(db: Session, domain: Domain, actor: str, label: str) -> Job | None:
    """DNS now; certificate via the agent."""
    check_dns(db, domain)
    db.commit()
    return queue_status(db, domain.server_id, actor, label)


def queue_status(
    db: Session, server_id: str, actor: str = "system", label: str = "VPSPilot"
) -> Job | None:
    server = db.get(Server, server_id)
    hosts = [
        d.hostname
        for d in db.scalars(
            select(Domain).where(
                Domain.server_id == server_id,
                Domain.tls_mode != "off",
                # A wildcard's certificates are per name, made on demand.
                ~Domain.hostname.startswith("*."),
            )
        )
    ]
    if (
        not hosts
        or server is None
        or server.enrolled_at is None
        or server.revoked_at is not None
    ):
        return None
    try:
        job, _ = jobs.create(
            db,
            server,
            "proxy.status",
            {"hosts": hosts[:200]},
            actor,
            label,
            audited=False,
        )
    except jobs.JobError:
        return None
    return job


def refresh_due(db: Session) -> int:
    """Called by the monitoring loop: re-check certificates and DNS every
    few hours so expiry alerts have fresh data."""
    queued = 0
    cutoff = _now() - STATUS_EVERY
    servers = set()
    for d in db.scalars(select(Domain)):
        # A wildcard has no certificate of its own to read, only DNS.
        wildcard = is_wildcard(d.hostname)
        checked = d.dns_checked_at if wildcard else d.cert_checked_at
        if (
            checked is None
            or (checked.tzinfo is None and checked.replace(tzinfo=UTC) < cutoff)
            or (checked.tzinfo and checked < cutoff)
        ):
            if not wildcard:
                servers.add(d.server_id)
            check_dns(db, d)
    db.commit()
    for server_id in servers:
        if queue_status(db, server_id):
            queued += 1
    return queued


# ---------------------------------------------------------------------------
# Job outcomes
# ---------------------------------------------------------------------------


def _parse_not_after(value: str) -> datetime | None:
    # openssl prints e.g. "Jan 12 10:00:00 2027 GMT"
    try:
        return datetime.strptime(
            value.replace("  ", " "), "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=UTC)
    except ValueError:
        try:
            return parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return None


def on_job_finished(db: Session, job: Job) -> None:
    if job.type == "proxy.apply":
        for d in db.scalars(select(Domain).where(Domain.apply_job_id == job.id)):
            if job.status == "succeeded":
                d.status, d.error = "active", None
            else:
                d.status = "error"
                d.error = (job.error or f"Job {job.status}")[:500]
    elif job.type == "proxy.status" and job.status == "succeeded":
        import json

        try:
            body = json.loads(jobs.job_output(job) or "{}")
        except ValueError:
            return
        by_host = {c.get("host"): c for c in body.get("certificates") or []}
        for d in db.scalars(select(Domain).where(Domain.server_id == job.server_id)):
            cert = by_host.get(d.hostname)
            if cert is None:
                continue
            d.cert_checked_at = _now()
            if cert.get("ok"):
                d.cert_issuer = (cert.get("issuer") or "")[:120] or None
                d.cert_expires_at = _parse_not_after(cert.get("not_after") or "")
                d.cert_error = None
            else:
                d.cert_error = (cert.get("error") or "No certificate")[:300]


jobs.on_finished.append(on_job_finished)
