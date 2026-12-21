"""Moving everything a server runs to another one.

Prepare (the old server keeps serving):

  build      Docker apps are built (or pulled) on the new server ahead of
             time. The new server's proxy takes the domains too and fetches
             their certificates: the old server passes Let's Encrypt's
             challenges on to it.

Switch (a short downtime, while the data is copied):

  stop       the old server's apps stop, so nothing writes any more
  databases  each managed database is stopped there, its volume copied whole
             and the database started on the new server with the same name,
             data, logins and passwords (apps' connection URLs keep working:
             they name the container, vpdb-<name>, not a server)
  apps       each app is released on the new server: Docker apps from the
             image built ahead, the others built at the commit that was live
  files      the apps' files are copied over
  domains    apps, databases and domains now belong to the new server, and
             the old server's proxy forwards visitors to it

Then the move is forwarding: everything runs on the new server, and visitors
whose DNS still points at the old one are passed on. Once DNS no longer
points at the old server and nobody has reached it for a while, the move
finishes by itself: the old server stops forwarding and its stopped copies
are removed (database volumes stay there as a safety copy).

If the switch fails, everything goes back to the old server.
"""

import copy
import ipaddress
import logging
import re
import secrets
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.apps import service as apps
from app.apps.models import Application, AppMove, Deployment
from app.core import artifacts
from app.core.security import new_id
from app.jobs import service as jobs
from app.jobs.models import Job
from app.servers.models import Server, ServerMove

logger = logging.getLogger(__name__)

MOVE_AGENT = (1, 1, 14)
# How the agent tags the images it builds: vpspilot/<app>:<tag>.
IMAGE_PREFIX = "vpspilot"
ACTIVE = ("preparing", "switching", "forwarding")
# Jobs wait their turn behind the move's other jobs (an agent runs one at
# a time): a build or a copy can take a while.
QUEUE_TTL = timedelta(hours=6)
# How long the new server may take to get its certificates.
CERT_WAIT = timedelta(minutes=15)
CERT_EVERY = timedelta(seconds=30)
DNS_EVERY = timedelta(minutes=5)
# Finished once DNS has moved and the old server has had nobody to pass on
# for this long (DNS caches can hold the old address for up to a day).
QUIET = timedelta(hours=24)


class MoveError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class _Wait(Exception):
    """The current step is waiting for jobs."""


class _Fail(Exception):
    pass


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime) -> str:
    return value.isoformat()


def _parse(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _version(server: Server) -> tuple[int, ...]:
    try:
        return tuple(int(p) for p in (server.agent_version or "0").split(".")[:3])
    except ValueError:
        return (0,)


def _arch(server: Server) -> str | None:
    arch = (server.arch or "").lower()
    return {"x86_64": "amd64", "aarch64": "arm64"}.get(arch, arch or None)


def _usable(server: Server | None) -> bool:
    return (
        server is not None
        and server.enrolled_at is not None
        and server.revoked_at is None
    )


# ---------------------------------------------------------------------------
# Lookups
# ---------------------------------------------------------------------------


def active_for(db: Session, server_id: str) -> ServerMove | None:
    """The move a server is part of (either end), if any."""
    return db.scalar(
        select(ServerMove).where(
            ServerMove.status.in_(ACTIVE),
            or_(
                ServerMove.source_server_id == server_id,
                ServerMove.target_server_id == server_id,
            ),
        )
    )


def latest_for(db: Session, server_id: str) -> ServerMove | None:
    return db.scalar(
        select(ServerMove)
        .where(
            or_(
                ServerMove.source_server_id == server_id,
                ServerMove.target_server_id == server_id,
            )
        )
        .order_by(ServerMove.created_at.desc())
        .limit(1)
    )


def switching(db: Session, server_id: str) -> bool:
    """Its apps are stopped or being copied (scheduled jobs wait)."""
    return (
        db.scalar(
            select(ServerMove.id).where(
                ServerMove.status == "switching",
                or_(
                    ServerMove.source_server_id == server_id,
                    ServerMove.target_server_id == server_id,
                ),
            )
        )
        is not None
    )


def builds_on(db: Session, app: Application, server_id: str) -> bool:
    """An app being built ahead on the server it's moving to (it may read
    the app's variables there, like a deploy)."""
    move = db.scalar(
        select(ServerMove).where(
            ServerMove.status.in_(("preparing", "switching")),
            ServerMove.source_server_id == app.server_id,
            ServerMove.target_server_id == server_id,
        )
    )
    return move is not None and any(
        e["id"] == app.id for e in (move.state or {}).get("apps", [])
    )


def _apps_on(db: Session, server_id: str) -> list[Application]:
    return list(
        db.scalars(
            select(Application)
            .where(Application.server_id == server_id)
            .order_by(Application.created_at)
        )
    )


def _instances_on(db: Session, server_id: str) -> list[Any]:
    from app.databases.models import DatabaseInstance

    return list(
        db.scalars(
            select(DatabaseInstance)
            .where(DatabaseInstance.server_id == server_id)
            .order_by(DatabaseInstance.created_at)
        )
    )


def _domains_on(db: Session, server_id: str) -> list[Any]:
    from app.domains.models import Domain

    return list(
        db.scalars(
            select(Domain)
            .where(Domain.server_id == server_id)
            .order_by(Domain.hostname)
        )
    )


def _has_files(app: Application) -> bool:
    return app.runtime != "docker" or bool(app.data_path)


# ---------------------------------------------------------------------------
# Addresses
# ---------------------------------------------------------------------------


def _ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _forwardable(ip: Any) -> bool:
    return ip is not None and not (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    )


def forward_address(server: Server) -> str | None:
    """Where another server reaches this one: its own public IPv4, else the
    address it connects from (behind NAT), else public IPv6, else private."""
    own = [ip for ip in map(_ip, server.ip_addresses or []) if _forwardable(ip)]
    seen = _ip(server.public_ip or "")
    for pick in (
        [ip for ip in own if ip.version == 4 and ip.is_global],
        [seen] if _forwardable(seen) and seen.version == 4 else [],
        [ip for ip in own if ip.version == 6 and ip.is_global],
        [seen] if _forwardable(seen) else [],
        [ip for ip in own if ip.version == 4],
    ):
        if pick:
            return str(pick[0])
    return None


def _addresses(server: Server) -> set[str]:
    out = {str(ip) for ip in map(_ip, server.ip_addresses or []) if ip is not None}
    if server.public_ip:
        out.add(server.public_ip)
    return out


def _trusted(source: Server, forward_to: str) -> list[str]:
    """The addresses the old server's visits come from: the new server takes
    the visitor's own address from their X-Forwarded-For."""
    private = not ipaddress.ip_address(forward_to).is_global
    out = []
    for ip in [*map(_ip, source.ip_addresses or []), _ip(source.public_ip or "")]:
        if not _forwardable(ip) or str(ip) in out:
            continue
        if ip.is_global or (private and ip.version == 4):
            out.append(str(ip))
    return out[:16]


# ---------------------------------------------------------------------------
# Plan and start
# ---------------------------------------------------------------------------


def _blockers(db: Session, source: Server, target: Server) -> list[str]:
    """Why moving source to target can't start (empty: it can)."""
    out = []
    if target.id == source.id:
        out.append("Pick another server")
    for server in (source, target):
        if not _usable(server):
            out.append(f"{server.name} has no active agent")
        elif _version(server) < MOVE_AGENT:
            out.append(
                f"{server.name}'s agent ({server.agent_version or 'unknown'}) can't "
                f"move servers yet. Upgrade it to {'.'.join(map(str, MOVE_AGENT))} "
                "or later from the server's page."
            )
    for server in (source, target):
        if active_for(db, server.id):
            out.append(f"{server.name} is already part of a move")
    if db.scalar(
        select(AppMove.id).where(
            AppMove.status.in_(("running", "waiting_dns")),
            or_(
                AppMove.source_server_id == source.id,
                AppMove.target_server_id == source.id,
            ),
        )
    ):
        out.append(f"An app is being moved to or from {source.name}: finish it first")
    managed = [i for i in _instances_on(db, source.id) if i.mode == "managed"]
    app_list = _apps_on(db, source.id)
    if _arch(source) != _arch(target) and any(i.engine == "postgres" for i in managed):
        out.append(
            f"{source.name} and {target.name} have different processors "
            f"({source.arch} and {target.arch}): PostgreSQL's data can't be copied "
            "between them as is"
        )
    capabilities = target.capabilities or {}
    if (managed or any(a.runtime != "systemd" for a in app_list)) and (
        capabilities.get("docker") is False
    ):
        out.append(f"{target.name} has no Docker")
    if any(a.runtime == "systemd" for a in app_list) and (
        capabilities.get("systemd") is False
    ):
        out.append(f"{target.name} has no systemd")
    taken = set(apps._ports_in_use(target)) | {
        i.local_port for i in _instances_on(db, target.id) if i.local_port
    }
    for instance in managed:
        if instance.status in ("creating", "removing", "error"):
            out.append(f"The database {instance.name} is {instance.status}")
        if instance.local_port and instance.local_port in taken:
            out.append(
                f"Port {instance.local_port} ({instance.name}'s local port) is "
                f"already used on {target.name}"
            )
    if _usable(target) and not forward_address(target):
        out.append(f"{target.name} hasn't reported an address yet")
    return out


def plan(db: Session, source: Server) -> dict[str, Any]:
    """What a move would take along, and where it could go."""
    instances = _instances_on(db, source.id)
    targets = []
    for server in db.scalars(select(Server).order_by(Server.name)):
        if server.id == source.id or server.enrolled_at is None:
            continue
        reasons = _blockers(db, source, server)
        targets.append(
            {
                "id": server.id,
                "name": server.name,
                "address": forward_address(server),
                "blockers": reasons,
            }
        )
    return {
        "apps": [
            {
                "id": a.id,
                "name": a.name,
                "runtime": a.runtime,
                "deployed": a.current_deployment_id is not None,
                "files": _has_files(a),
            }
            for a in _apps_on(db, source.id)
        ],
        "databases": [
            {"id": i.id, "name": i.name, "engine": i.engine, "mode": i.mode}
            for i in instances
        ],
        "domains": [d.hostname for d in _domains_on(db, source.id)],
        "control_plane": bool(source.is_control_plane),
        "targets": targets,
    }


def _port_for(db: Session, target: Server, app: Application, claimed: set[int]) -> int:
    used = set(
        db.scalars(
            select(Application.host_port).where(Application.server_id == target.id)
        )
    )
    used |= set(apps._ports_in_use(target)) | claimed
    if app.host_port not in used:
        return app.host_port
    port = apps.FIRST_HOST_PORT
    while port in used:
        port += 1
    return port


def _app_entry(
    db: Session, app: Application, target: Server, claimed: set[int]
) -> dict[str, Any]:
    current = (
        db.get(Deployment, app.current_deployment_id)
        if app.current_deployment_id
        else None
    )
    port = _port_for(db, target, app, claimed)
    claimed.add(port)
    return {
        "id": app.id,
        "name": app.name,
        "runtime": app.runtime,
        "old_port": app.host_port,
        "port": port,
        "deployed": current is not None,
        "commit": current.commit_sha if current else None,
        # What runs on the old server, copied as is if VPSPilot built it.
        "live_image": current.image_ref if current else None,
        "image": None,
        "files": _has_files(app) and current is not None,
        "stage": "release",
    }


def _db_entry(instance: Any) -> dict[str, Any]:
    return {
        "id": instance.id,
        "name": instance.name,
        "engine": instance.engine,
        "stage": "pack",
    }


def start(
    db: Session,
    source: Server,
    target: Server,
    actor: str,
    label: str,
    forward_to: str | None = None,
) -> ServerMove:
    reasons = _blockers(db, source, target)
    if reasons:
        raise MoveError(409, reasons[0])
    address = forward_to or forward_address(target)
    ip = _ip(address or "")
    if not _forwardable(ip):
        raise MoveError(422, f"{address or 'No address'} can't be forwarded to")
    app_list = _apps_on(db, source.id)
    instances = _instances_on(db, source.id)
    domain_list = _domains_on(db, source.id)
    if not (app_list or instances or domain_list):
        raise MoveError(409, f"{source.name} runs nothing VPSPilot can move")
    claimed: set[int] = set()
    # Domains that reach the old server now: the new one needs their
    # certificates before the switch.
    old = _addresses(source)
    cert_hosts = [
        d.hostname
        for d in domain_list
        if d.tls_mode == "auto"
        and not d.hostname.startswith("*.")
        and set(_resolve(d.hostname))
        & (old | set((d.meta or {}).get("public_ips") or []))
    ][:200]
    move = ServerMove(
        id=new_id(),
        source_server_id=source.id,
        target_server_id=target.id,
        status="preparing",
        step="build",
        state={
            "actor": actor,
            "forward_to": str(ip),
            "trusted": _trusted(source, str(ip)),
            "apps": [_app_entry(db, a, target, claimed) for a in app_list],
            "databases": [_db_entry(i) for i in instances if i.mode == "managed"],
            "cert_hosts": cert_hosts,
        },
        created_by=label[:64],
        created_at=_now(),
    )
    db.add(move)
    db.commit()
    advance(db, move)
    return move


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------


def _key(move: ServerMove, tag: str) -> str:
    """Marks the job as the move's (databases leave its records alone) and
    makes queueing it twice harmless."""
    return f"move:{move.id[:20]}:{tag}"[:64]


def _queue(
    db: Session,
    move: ServerMove,
    server: Server,
    job_type: str,
    payload: dict[str, Any],
    tag: str,
) -> Job:
    try:
        job, created = jobs.create(
            db,
            server,
            job_type,
            payload,
            move.state["actor"],
            move.created_by,
            idempotency_key=_key(move, tag),
        )
    except jobs.JobError as error:
        raise _Fail(error.detail) from None
    if created:
        job.expires_at = _now() + QUEUE_TTL
        db.commit()
    return job


def _done(db: Session, job_id: str | None, what: str) -> Job:
    """The job if it succeeded; raises _Wait or _Fail otherwise."""
    job = db.get(Job, job_id) if job_id else None
    if job is None:
        raise _Fail(f"{what}: the job is gone")
    if job.status in ("queued", "running"):
        raise _Wait()
    if job.status != "succeeded":
        raise _Fail(f"{what} failed: {job.error or job.status}")
    return job


def _each(entries: list[dict[str, Any]], step) -> None:
    """Moves every entry on as far as it goes; waits if any has to."""
    waiting = False
    for entry in entries:
        try:
            step(entry)
        except _Wait:
            waiting = True
    if waiting:
        raise _Wait()


def _apply(db: Session, server_id: str, move: ServerMove) -> None:
    from app.domains import service as domains

    try:
        domains.apply(db, server_id, move.state["actor"], move.created_by)
    except domains.DomainError as error:
        logger.warning("server move %s: proxy not updated: %s", move.id, error.detail)


# ---------------------------------------------------------------------------
# Prepare: build ahead, certificates
# ---------------------------------------------------------------------------


def _source_for(app: Application, entry: dict[str, Any], db: Session) -> dict:
    if app.source_type == "git":
        return {
            "type": "git",
            "url": app.repo_url,
            "ref": entry["commit"] or app.branch or "main",
            "auth": app.github_repo_id is not None,
        }
    current = (
        db.get(Deployment, app.current_deployment_id)
        if app.current_deployment_id
        else None
    )
    image = (current.image_ref if current else None) or app.image
    return {"type": "image", "image": image, "pull": True}


COPIES = ("image", "source")


def _copy(
    db: Session,
    move: ServerMove,
    state: dict,
    entry: dict[str, Any],
    kind: str,
    what: dict[str, Any],
    label: str,
    source: Server,
    target: Server,
) -> bool:
    """Copies an app's image or code from the old server to the new one.
    True once it's there, False if that failed (it's built or fetched there
    instead)."""
    if entry.get(f"{kind}_done"):
        return True
    if entry.get(f"{kind}_failed"):
        return False
    tag = f"{kind}:{entry['id']}"
    if not entry.get(f"{kind}_pack"):
        # One at a time: each passes through the control plane's disk.
        if any(
            e.get(f"{k}_pack") and not e.get(f"{k}_done") and not e.get(f"{k}_failed")
            for e in state["apps"]
            for k in COPIES
        ):
            raise _Wait()
        payload = {"kind": kind, **what}
        job = _queue(db, move, source, "move.pack", payload, f"pack-{tag}")
        entry[f"{kind}_pack"] = job.id
        raise _Wait()
    name = f"{entry[f'{kind}_pack']}.out"
    try:
        _done(db, entry[f"{kind}_pack"], f"Copying {label} on {source.name}")
        if not entry.get(f"{kind}_unpack"):
            if not artifacts.exists(name):
                raise _Fail(f"{label} never arrived")
            payload = {"kind": kind, **what, "from_job": entry[f"{kind}_pack"]}
            payload["size"] = artifacts.size(name)
            job = _queue(db, move, target, "move.unpack", payload, f"unpack-{tag}")
            entry[f"{kind}_unpack"] = job.id
            raise _Wait()
        _done(db, entry[f"{kind}_unpack"], f"Copying {label} to {target.name}")
    except _Fail as error:
        entry[f"{kind}_failed"] = str(error)[:300]
        artifacts.delete(name)
        return False
    artifacts.delete(name)
    entry[f"{kind}_done"] = True
    return True


def _repo_access(db: Session, app: Application, error: str | None) -> str:
    """Why the new server couldn't fetch the code, when VPSPilot can tell."""
    if app.source_type != "git" or "Couldn't fetch" not in (error or ""):
        return ""
    if app.github_repo_id is None:
        return (
            f". {app.name} isn't linked to VPSPilot's GitHub App, so only a public "
            "repository can be fetched: link it on the app's settings"
        )
    if apps.git_token(db, app) is None:
        return (
            ". VPSPilot's GitHub App can't read this repository any more: check "
            "which repositories it may access on GitHub"
        )
    return ""


def _copy_failures(entry: dict[str, Any]) -> str:
    return "".join(
        f" (copying its {'code' if kind == 'source' else kind} failed: "
        f"{entry[kind + '_failed']})"
        for kind in COPIES
        if entry.get(f"{kind}_failed")
    )


def _build(
    db: Session, move: ServerMove, state: dict, source: Server, target: Server
) -> None:
    """Gets every app ready on the new server while the old one still
    serves. A Docker app's image is copied as it runs there; what has to be
    built there (other apps, or another processor kind) gets its code at
    the live commit copied over, so the new server needn't reach the
    repository. Docker apps are built ahead; the others at the switch."""

    def one(entry: dict[str, Any]) -> None:
        if not entry["deployed"]:
            return
        app = db.get(Application, entry["id"])
        if app is None:
            return
        docker = entry["runtime"] == "docker"
        image = entry.get("live_image") or ""
        if (
            docker
            and not entry["image"]
            and _arch(source) == _arch(target)
            and image.startswith(f"{IMAGE_PREFIX}/{app.name}:")
        ):
            what = {"app": app.name, "image": image}
            if _copy(
                db, move, state, entry, "image", what, f"{app.name}'s image",
                source, target,
            ):  # fmt: skip
                entry["image"] = image
        if docker and entry["image"]:
            return
        commit = entry["commit"] or ""
        if app.source_type == "git" and re.fullmatch(r"[0-9a-f]{40}", commit):
            what = {"app": app.name, "runtime": app.runtime, "commit": commit}
            _copy(
                db, move, state, entry, "source", what, f"{app.name}'s code",
                source, target,
            )  # fmt: skip
        if not docker:
            return
        if not entry.get("build"):
            payload = apps._payload(
                app, SimpleNamespace(id=new_id()), _source_for(app, entry, db)
            )
            payload.update(host_port=entry["port"], build_only=True)
            job = _queue(db, move, target, "app.deploy", payload, f"build:{app.id}")
            entry["build"] = job.id
            raise _Wait()
        what = f"Building {app.name} on {target.name}"
        build = db.get(Job, entry["build"])
        if build is not None and build.status in ("failed", "canceled", "expired"):
            error = build.error or build.status
            state["failure"] = {
                "app": app.name,
                "deployment_id": None,
                "output": _last_output(db, build.id),
            }
            raise _Fail(
                f"{what} failed: {error}"
                + _copy_failures(entry)
                + _repo_access(db, app, error)
            )
        job = _done(db, entry["build"], what)
        entry["image"] = (job.result or {}).get("image_ref")
        if not entry["image"]:
            raise _Fail(f"{what} gave no image")
        if not entry["commit"]:
            entry["commit"] = (job.result or {}).get("commit_sha")

    _each(state["apps"], one)


def _resolve(host: str) -> list[str]:
    from app.domains import service as domains

    name = (
        f"vpspilot-{secrets.token_hex(4)}.{host[2:]}"
        if domains.is_wildcard(host)
        else host
    )
    try:
        return domains._dns_pool.submit(domains._resolve, name).result(timeout=4)
    except (OSError, FutureTimeout):
        return []


def _certificates(
    db: Session, move: ServerMove, state: dict, source: Server, target: Server
) -> None:
    """Waits until the new server has a certificate for each domain that
    reaches the old one (it gets them through the old server)."""
    hosts = state.get("cert_hosts") or []
    state.setdefault("certs_since", _iso(_now()))
    if not hosts:
        return
    job_id = state.get("certs_job")
    if job_id:
        job = db.get(Job, job_id)
        if job is not None and job.status in ("queued", "running"):
            raise _Wait()
        if job is not None and job.status == "succeeded":
            import json

            try:
                body = json.loads(jobs.job_output(job) or "{}")
            except ValueError:
                body = {}
            ok = {c.get("host") for c in body.get("certificates") or [] if c.get("ok")}
            state["certs_missing"] = [h for h in hosts if h not in ok]
            if not state["certs_missing"]:
                return
    missing = state.get("certs_missing") or hosts
    if _now() - _parse(state["certs_since"]) > CERT_WAIT:
        raise _Fail(
            f"{target.name} couldn't get a certificate for {', '.join(missing[:3])}"
            f"{' and others' if len(missing) > 3 else ''}. Its Let's Encrypt "
            f"checks come through {source.name}: make sure {target.name} accepts "
            f"connections on ports 80 and 443 at {state['forward_to']}."
        )
    checked = _parse(state.get("certs_checked"))
    if checked and _now() - checked < CERT_EVERY:
        raise _Wait()
    try:
        job, _ = jobs.create(
            db,
            target,
            "proxy.status",
            {"hosts": hosts},
            "system",
            "VPSPilot",
            audited=False,
        )
    except jobs.JobError as error:
        raise _Fail(error.detail) from None
    state["certs_job"], state["certs_checked"] = job.id, _iso(_now())
    raise _Wait()


# ---------------------------------------------------------------------------
# Switch
# ---------------------------------------------------------------------------


def _rescan(db: Session, state: dict, source: Server, target: Server) -> None:
    """Apps and databases added on the old server since the move started."""
    known = {e["id"] for e in state["apps"]}
    claimed = {e["port"] for e in state["apps"]}
    for app in _apps_on(db, source.id):
        if app.id not in known:
            state["apps"].append(_app_entry(db, app, target, claimed))
    known = {e["id"] for e in state["databases"]}
    for instance in _instances_on(db, source.id):
        if instance.mode == "managed" and instance.id not in known:
            state["databases"].append(_db_entry(instance))


def _stop(
    db: Session, move: ServerMove, state: dict, source: Server, target: Server
) -> None:
    if "stop" not in state:
        _rescan(db, state, source, target)
        running = [
            {"app": e["name"], "runtime": e["runtime"]}
            for e in state["apps"]
            if e["deployed"] and db.get(Application, e["id"]) is not None
        ]
        if not running:
            state["stop"] = None
            return
        job = _queue(
            db, move, source, "move.apps", {"apps": running, "action": "stop"}, "stop"
        )
        state["stop"] = job.id
        raise _Wait()
    if state["stop"]:
        _done(db, state["stop"], f"Stopping the apps on {source.name}")


def _databases(
    db: Session, move: ServerMove, state: dict, source: Server, target: Server
) -> None:
    from app.databases import service as databases
    from app.databases.models import DatabaseInstance

    def one(entry: dict[str, Any]) -> None:
        instance = db.get(DatabaseInstance, entry["id"])
        if instance is None or entry["stage"] == "done":
            entry["stage"] = "done"
            return
        if entry["stage"] == "pack":
            if not entry.get("pack"):
                job = _queue(
                    db,
                    move,
                    source,
                    "move.pack",
                    {"kind": "database", "name": instance.name, "restart": False},
                    f"pack-db:{instance.id}",
                )
                entry["pack"] = job.id
                raise _Wait()
            _done(db, entry["pack"], f"Copying {instance.name} on {source.name}")
            if not artifacts.exists(f"{entry['pack']}.out"):
                raise _Fail(f"{instance.name}'s copy never arrived")
            entry["stage"] = "unpack"
        if entry["stage"] == "unpack":
            if not entry.get("unpack"):
                job = _queue(
                    db,
                    move,
                    target,
                    "move.unpack",
                    {
                        "kind": "database",
                        "name": instance.name,
                        "from_job": entry["pack"],
                        "size": artifacts.size(f"{entry['pack']}.out"),
                    },
                    f"unpack-db:{instance.id}",
                )
                entry["unpack"] = job.id
                raise _Wait()
            _done(db, entry["unpack"], f"Copying {instance.name} to {target.name}")
            entry["filled"] = True
            artifacts.delete(f"{entry['pack']}.out")
            entry["stage"] = "create"
        if entry["stage"] == "create":
            if not entry.get("create"):
                spec = databases.ENGINES[instance.engine]
                payload: dict[str, Any] = {
                    "instance_id": instance.id,
                    "name": instance.name,
                    "engine": instance.engine,
                    "version": instance.version,
                }
                if instance.engine == "postgres":
                    payload["user"] = instance.admin_user or spec["admin"]
                if instance.engine != "redis" and instance.default_database:
                    payload["database"] = instance.default_database
                if instance.local_port:
                    payload["local_port"] = instance.local_port
                job = _queue(
                    db, move, target, "db.create", payload, f"create-db:{instance.id}"
                )
                entry["create"] = job.id
                raise _Wait()
            _done(db, entry["create"], f"Starting {instance.name} on {target.name}")
            entry["stage"] = "done"

    _each(state["databases"], one)


def _last_output(db: Session, job_id: str | None, limit: int = 15) -> list[str]:
    """What the app (or its build) printed last, to show why it failed: the
    container's own output when the agent included it."""
    job = db.get(Job, job_id) if job_id else None
    lines = ((jobs.job_output(job) if job else None) or "").splitlines()
    marker = "==> Container logs:"
    if marker in lines:
        lines = lines[len(lines) - lines[::-1].index(marker) :]
    lines = [line for line in lines if line.strip() and not line.startswith("==> ")]
    return [line[:300] for line in lines[-limit:]]


def _release(
    db: Session, move: ServerMove, state: dict, source: Server, target: Server
) -> None:
    def one(entry: dict[str, Any]) -> None:
        app = db.get(Application, entry["id"])
        if app is None or entry["stage"] == "done":
            entry["stage"] = "done"
            return
        if not entry.get("moved"):
            app.server_id, app.host_port = target.id, entry["port"]
            entry["moved"] = True
            db.commit()
        if not entry["deployed"]:
            entry["stage"] = "done"
            return
        if entry["runtime"] == "docker":
            # Its data volume is filled first: the app starts on its own data.
            _copy_files(db, move, entry, app, source, target)
        if not entry.get("deployment"):
            if entry["image"]:
                # Built ahead: released as is, like a rollback (no release
                # command: the data it would migrate came along as it was).
                code = {"type": "image", "image": entry["image"], "pull": False}
                requested = entry["image"]
            else:
                code = _source_for(app, entry, db)
                requested = code.get("ref") or code.get("image")
            deployment = Deployment(
                id=new_id(),
                application_id=app.id,
                server_id=target.id,
                status="queued",
                trigger="move",
                requested_ref=requested,
                commit_sha=entry["commit"],
                created_by=move.created_by[:64],
                spec={},
                created_at=_now(),
            )
            db.add(deployment)
            db.flush()
            job = _queue(
                db,
                move,
                target,
                "app.deploy",
                apps._payload(app, deployment, code),
                f"release:{app.id}",
            )
            existing = db.scalar(select(Deployment).where(Deployment.job_id == job.id))
            if existing is not None:
                db.delete(deployment)
                deployment = existing
            else:
                deployment.job_id = job.id
                deployment.spec = {
                    k: v for k, v in job.payload.items() if k != "source"
                }
            db.commit()
            entry["deployment"] = deployment.id
            raise _Wait()
        deployment = db.get(Deployment, entry["deployment"])
        if deployment is None or deployment.status in ("queued", "running"):
            raise _Wait()
        if deployment.status != "succeeded":
            reason = (deployment.error or deployment.status).replace(
                "(see above: ", "("
            )
            reason += _copy_failures(entry) + _repo_access(db, app, reason)
            state["failure"] = {
                "app": app.name,
                "deployment_id": deployment.id,
                "output": _last_output(db, deployment.job_id),
            }
            raise _Fail(f"Releasing {app.name} on {target.name} failed: {reason}")
        entry["stage"] = "done"

    _each(state["apps"], one)


def _copy_files(
    db: Session,
    move: ServerMove,
    entry: dict[str, Any],
    app: Application,
    source: Server,
    target: Server,
) -> None:
    """Copies the app's files (raises _Wait until they're there)."""
    if not entry["files"] or entry.get("files_done"):
        return
    what = {"kind": "files", "app": app.name, "runtime": app.runtime}
    if not entry.get("pack"):
        job = _queue(db, move, source, "move.pack", what, f"pack-files:{app.id}")
        entry["pack"] = job.id
        raise _Wait()
    _done(db, entry["pack"], f"Copying {app.name}'s files on {source.name}")
    if not entry.get("unpack"):
        if not artifacts.exists(f"{entry['pack']}.out"):
            raise _Fail(f"{app.name}'s files never arrived")
        job = _queue(
            db,
            move,
            target,
            "move.unpack",
            {
                **what,
                "from_job": entry["pack"],
                "size": artifacts.size(f"{entry['pack']}.out"),
            },
            f"unpack-files:{app.id}",
        )
        entry["unpack"] = job.id
        raise _Wait()
    _done(db, entry["unpack"], f"Copying {app.name}'s files to {target.name}")
    artifacts.delete(f"{entry['pack']}.out")
    entry["files_done"] = True


def _files(
    db: Session, move: ServerMove, state: dict, source: Server, target: Server
) -> None:
    """The other apps' files, once they run there (a systemd app's folder
    and a compose app's volumes only exist then)."""

    def one(entry: dict[str, Any]) -> None:
        app = db.get(Application, entry["id"])
        if app is not None:
            _copy_files(db, move, entry, app, source, target)

    _each(state["apps"], one)


def _hand_over(
    db: Session, move: ServerMove, state: dict, source: Server, target: Server
) -> None:
    """The new server owns it all now; the old one forwards visitors."""
    copied = {e["id"] for e in state["databases"] if e["stage"] == "done"}
    state["instances"] = []
    for instance in _instances_on(db, source.id):
        # One created during the switch wasn't copied: it stays.
        if instance.mode == "managed" and instance.id not in copied:
            continue
        instance.server_id = target.id
        state["instances"].append(instance.id)
    # Apps added after the scan (the switch takes a moment) stay put.
    state["domains"] = []
    for domain in _domains_on(db, source.id):
        app = (
            db.get(Application, domain.application_id)
            if domain.application_id
            else None
        )
        if app is not None and app.server_id != target.id:
            continue
        domain.server_id = target.id
        state["domains"].append({"id": domain.id, "host": domain.hostname})
    state["forwarding_since"] = _iso(_now())
    move.status, move.step = "forwarding", "dns"
    move.state = copy.deepcopy(state)
    db.commit()
    _apply(db, target.id, move)
    _apply(db, source.id, move)


# ---------------------------------------------------------------------------
# Advancing
# ---------------------------------------------------------------------------


def _save(db: Session, move: ServerMove, state: dict) -> None:
    move.state = copy.deepcopy(state)
    db.commit()


def advance(db: Session, move: ServerMove) -> None:
    """Do whatever the move can do now; it picks up where it left off."""
    db.refresh(move, with_for_update=True)
    if move.status not in ("preparing", "switching"):
        db.commit()
        return
    source = db.get(Server, move.source_server_id)
    target = db.get(Server, move.target_server_id)
    state = copy.deepcopy(move.state)
    try:
        if not _usable(source) or not _usable(target):
            raise _Fail("One of the servers lost its agent")
        while True:
            if move.step == "build":
                if not state.get("proxies"):
                    # Old server first: it passes the new one's certificate
                    # checks on.
                    state["proxies"] = True
                    _save(db, move, state)
                    _apply(db, source.id, move)
                    _apply(db, target.id, move)
                _build(db, move, state, source, target)
                _certificates(db, move, state, source, target)
                move.status, move.step = "switching", "stop"
                move.switched_at = _now()
                _save(db, move, state)
            elif move.step == "stop":
                _stop(db, move, state, source, target)
                move.step = "databases"
            elif move.step == "databases":
                _databases(db, move, state, source, target)
                move.step = "apps"
            elif move.step == "apps":
                _release(db, move, state, source, target)
                move.step = "files"
            elif move.step == "files":
                _files(db, move, state, source, target)
                move.step = "domains"
            elif move.step == "domains":
                _hand_over(db, move, state, source, target)
                return
            else:
                break
            _save(db, move, state)
    except _Wait:
        pass
    except (_Fail, MoveError) as error:
        _failed(db, move, state, str(error))
        return
    except Exception as error:  # noqa: BLE001 - a step's own error
        logger.exception("server move %s failed", move.id)
        _failed(db, move, state, str(getattr(error, "detail", error)))
        return
    _save(db, move, state)


def _failed(db: Session, move: ServerMove, state: dict, reason: str) -> None:
    move.status, move.error = "failed", reason[:500]
    move.finished_at = _now()
    _save(db, move, state)
    for entry in [*state.get("apps", []), *state.get("databases", [])]:
        if entry.get("pack"):
            artifacts.delete(f"{entry['pack']}.out")
    for entry in state.get("apps", []):
        for key in ("image_pack", "source_pack"):
            if entry.get(key):
                artifacts.delete(f"{entry[key]}.out")
    if move.switched_at is not None:
        _undo(db, move, state)
    else:
        _apply(db, move.source_server_id, move)
        _apply(db, move.target_server_id, move)


def _undo(db: Session, move: ServerMove, state: dict) -> None:
    """Back to the old server: records, its databases and apps started again,
    the new server's copies removed. A volume the new server already had
    is never touched."""
    from app.databases.models import DatabaseInstance
    from app.domains.models import Domain

    source = db.get(Server, move.source_server_id)
    target = db.get(Server, move.target_server_id)
    for domain_id in [d["id"] for d in state.get("domains", [])]:
        domain = db.get(Domain, domain_id)
        if domain is not None:
            domain.server_id = move.source_server_id
    for instance_id in state.get("instances", []):
        instance = db.get(DatabaseInstance, instance_id)
        if instance is not None:
            instance.server_id = move.source_server_id
    for entry in state.get("apps", []):
        app = db.get(Application, entry["id"])
        if app is None or not entry.get("moved"):
            continue
        app.server_id, app.host_port = move.source_server_id, entry["old_port"]
        old = db.scalar(
            select(Deployment)
            .where(
                Deployment.application_id == app.id,
                Deployment.server_id == move.source_server_id,
                Deployment.status == "succeeded",
            )
            .order_by(Deployment.created_at.desc())
            .limit(1)
        )
        if old is not None:
            app.current_deployment_id = old.id
    db.commit()

    def queue(server: Server | None, job_type: str, payload: dict, tag: str) -> None:
        if not _usable(server):
            return
        try:
            _queue(db, move, server, job_type, payload, tag)
        except _Fail as error:
            logger.warning("server move %s: undo step skipped: %s", move.id, error)

    for entry in state.get("apps", []):
        if entry.get("deployment"):
            queue(
                target, "app.remove", {"app": entry["name"]}, f"undo-app:{entry['id']}"
            )
    for entry in state.get("databases", []):
        if entry.get("filled"):
            queue(
                target,
                "db.remove",
                {
                    "instance_id": entry["id"],
                    "name": entry["name"],
                    "delete_data": True,
                },
                f"undo-db:{entry['id']}",
            )
        if entry.get("pack"):
            queue(
                source,
                "db.control",
                {"instance_id": entry["id"], "name": entry["name"], "action": "start"},
                f"undo-start:{entry['id']}",
            )
    running = [
        {"app": e["name"], "runtime": e["runtime"]}
        for e in state.get("apps", [])
        if e["deployed"] and db.get(Application, e["id"]) is not None
    ]
    if state.get("stop") and running:
        queue(source, "move.apps", {"apps": running, "action": "start"}, "undo-apps")
    _apply(db, move.source_server_id, move)
    _apply(db, move.target_server_id, move)


def cancel(db: Session, move: ServerMove) -> ServerMove:
    if move.status != "preparing":
        raise MoveError(
            409,
            "The switch has started: it finishes or goes back on its own"
            if move.status == "switching"
            else "The move is over",
        )
    move.status, move.error, move.finished_at = "canceled", None, _now()
    db.commit()
    _apply(db, move.source_server_id, move)
    _apply(db, move.target_server_id, move)
    return move


def finish(db: Session, move: ServerMove, actor: str, label: str) -> ServerMove:
    """Stop forwarding and remove the old server's stopped copies (database
    volumes are kept there)."""
    if move.status != "forwarding":
        raise MoveError(409, "The move isn't forwarding visitors")
    move.status, move.step, move.finished_at = "done", "finished", _now()
    db.commit()
    _apply(db, move.target_server_id, move)
    _apply(db, move.source_server_id, move)
    source = db.get(Server, move.source_server_id)
    if not _usable(source):
        return move
    state = move.state
    for entry in state.get("apps", []):
        if entry.get("moved"):
            try:
                _queue(
                    db, move, source, "app.remove", {"app": entry["name"]},
                    f"remove-app:{entry['id']}",
                )  # fmt: skip
            except _Fail:
                pass
    for entry in state.get("databases", []):
        if entry.get("filled"):
            try:
                _queue(
                    db,
                    move,
                    source,
                    "db.remove",
                    {"instance_id": entry["id"], "name": entry["name"]},
                    f"remove-db:{entry['id']}",
                )
            except _Fail:
                pass
    return move


# ---------------------------------------------------------------------------
# Forwarding: when DNS has moved and nobody reaches the old server any more
# ---------------------------------------------------------------------------


def _watch(db: Session, move: ServerMove) -> None:
    from app.domains.models import Domain

    state = copy.deepcopy(move.state)
    checked = _parse(state.get("dns_checked"))
    if checked and _now() - checked < DNS_EVERY:
        return
    source = db.get(Server, move.source_server_id)
    target = db.get(Server, move.target_server_id)
    old = _addresses(source) if source else set()
    new = _addresses(target) if target else set()
    dns = {}
    for item in state.get("domains", []):
        domain = db.get(Domain, item["id"])
        if domain is None:
            continue
        found = set(_resolve(item["host"]))
        public = set((domain.meta or {}).get("public_ips") or [])
        dns[item["host"]] = (
            "old"
            if found & old
            else "new"
            if found & (new | public)
            else "elsewhere"
            if found
            else "missing"
        )
    state["dns"], state["dns_checked"] = dns, _iso(_now())
    move.state = state
    db.commit()
    if any(v == "old" for v in dns.values()):
        return
    last = max(
        _parse(state["forwarding_since"]),
        _parse(state.get("last_forwarded")) or _parse(state["forwarding_since"]),
    )
    if _now() - last >= QUIET:
        finish(db, move, "system", "VPSPilot")


def forwarded(
    db: Session, server: Server, rows: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Request counts from a server forwarding a move's visitors: they're the
    new server's visitors (it counts them itself), but they tell us the old
    server is still reached. Returns the rows that aren't the move's."""
    move = db.scalar(
        select(ServerMove).where(
            ServerMove.status == "forwarding", ServerMove.source_server_id == server.id
        )
    )
    if move is None:
        return rows
    hosts = {d["host"] for d in (move.state or {}).get("domains", [])}
    bases = {h[2:] for h in hosts if h.startswith("*.")}
    mine, rest = [], []
    for row in rows:
        host = row["host"]
        (mine if host in hosts or host.partition(".")[2] in bases else rest).append(row)
    if mine:
        latest = datetime.fromtimestamp(max(r["minute"] for r in mine), UTC)
        seen = _parse((move.state or {}).get("last_forwarded"))
        if seen is None or latest > seen:
            move.state = {**move.state, "last_forwarded": _iso(latest)}
            db.commit()
    return rest


# ---------------------------------------------------------------------------
# Proxies during a move (see domains.desired_sites)
# ---------------------------------------------------------------------------


def proxy_changes(db: Session, server_id: str) -> dict[str, Any]:
    """What a server's proxy does for a move it's part of:
    - add: (domain, host_port) the new server serves ahead of the switch
    - acme_to: where the old server passes certificate checks
    - forward: (domain, address), the old server's forwarded sites
    - trusted: servers whose X-Forwarded-For the new server believes."""
    from app.domains.models import Domain

    out: dict[str, Any] = {"add": [], "acme_to": None, "forward": [], "trusted": []}
    move = active_for(db, server_id)
    if move is None:
        return out
    state = move.state or {}
    ports = {e["id"]: e["port"] for e in state.get("apps", [])}
    if move.source_server_id == server_id:
        if move.status == "forwarding":
            for item in state.get("domains", []):
                domain = db.get(Domain, item["id"])
                if domain is not None:
                    out["forward"].append((domain, state["forward_to"]))
        else:
            out["acme_to"] = state["forward_to"]
    else:
        out["trusted"] = state.get("trusted", [])
        if move.status != "forwarding":
            out["add"] = [
                (d, ports.get(d.application_id))
                for d in _domains_on(db, move.source_server_id)
            ]
    return out


# ---------------------------------------------------------------------------
# Hooks
# ---------------------------------------------------------------------------


def on_job_finished(db: Session, job: Job) -> None:
    if (
        not (job.idempotency_key or "").startswith("move:")
        and job.type != "proxy.status"
    ):
        return
    for move in db.scalars(
        select(ServerMove).where(ServerMove.status.in_(("preparing", "switching")))
    ):
        if job.server_id in (move.source_server_id, move.target_server_id):
            advance(db, move)


def advance_all(db: Session) -> None:
    """Called by the background loop."""
    for move in list(
        db.scalars(
            select(ServerMove).where(ServerMove.status.in_(("preparing", "switching")))
        )
    ):
        advance(db, move)
    for move in list(
        db.scalars(select(ServerMove).where(ServerMove.status == "forwarding"))
    ):
        try:
            _watch(db, move)
        except Exception:  # noqa: BLE001 - try again next time
            logger.exception("server move %s: DNS check failed", move.id)
            db.rollback()


jobs.after_finished.append(on_job_finished)
