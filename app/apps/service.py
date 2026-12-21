"""Applications and deployments. A deployment is one `app.deploy` job on the
app's server; the job's outcome updates the deployment and, on success,
promotes it to the app's current release."""

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, delete, or_, select
from sqlalchemy.orm import Session

from app.apps.models import (
    AppErrorMetric,
    Application,
    AppUsageSample,
    Deployment,
    ErrorGroup,
    RequestMetric,
)
from app.audit import service as audit
from app.core.security import decrypt_secret, encrypt_secret, new_id
from app.github import service as github
from app.jobs import service as jobs
from app.jobs.models import Job, JobEvent
from app.notifications import service as notifications
from app.servers.models import Server

NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$")
ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
FIRST_HOST_PORT = 20000
# Agents older than this only run Docker apps.
RUNTIME_AGENT = {"systemd": (1, 1, 0), "compose": (1, 1, 0)}
WORKERS_AGENT = (1, 1, 10)
MAX_WORKERS = 10
RUNTIME_LABEL = {"systemd": "systemd", "compose": "Docker Compose"}


def _version(value: str | None) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in (value or "0").split(".")[:3])
    except ValueError:
        return (0,)


def _check_runtime(server: Server, runtime: str) -> None:
    needed = RUNTIME_AGENT.get(runtime)
    if needed and _version(server.agent_version) < needed:
        raise AppError(
            409,
            f"{server.name}'s agent ({server.agent_version or 'unknown'}) can't run "
            f"{RUNTIME_LABEL[runtime]} apps yet. Upgrade it to "
            f"{'.'.join(map(str, needed))} or later from the server's page.",
        )


def _check_workers(server: Server, app: Application) -> None:
    if app.workers and _version(server.agent_version) < WORKERS_AGENT:
        raise AppError(
            409,
            f"{server.name}'s agent ({server.agent_version or 'unknown'}) can't run "
            f"workers yet. Upgrade it to {'.'.join(map(str, WORKERS_AGENT))} or later "
            "from the server's page.",
        )


def clean_workers(runtime: str, workers: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Workers run beside Docker apps (a Compose app runs its own as services)."""
    if not workers:
        return []
    if runtime != "docker":
        raise AppError(
            422,
            "Workers run with the Docker runtime; a Compose app runs them as services",
        )
    names = [w["name"] for w in workers]
    twice = next((n for n in names if names.count(n) > 1), None)
    if twice:
        raise AppError(422, f"There are two workers called {twice}")
    return [{"name": w["name"], "command": w["command"]} for w in workers][:MAX_WORKERS]


ENV_PURPOSE = "app-env"
RESERVED_ENV = {"PORT"}  # set by VPSPilot from container_port


class AppError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _now() -> datetime:
    return datetime.now(UTC)


# ---------------------------------------------------------------------------
# Environment variables (encrypted at rest)
# ---------------------------------------------------------------------------


def encode_env(
    items: list[dict[str, Any]], existing: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Validate and encrypt env vars. A secret sent without a value keeps
    its stored value, since the browser never receives secret values."""
    previous = {e["key"]: e for e in existing}
    seen: set[str] = set()
    out = []
    for item in items:
        key = item["key"]
        if not ENV_KEY_RE.match(key):
            raise AppError(422, f"Invalid variable name: {key}")
        if key in RESERVED_ENV:
            raise AppError(422, f"{key} is set by VPSPilot")
        if key in seen:
            raise AppError(422, f"Duplicate variable: {key}")
        seen.add(key)
        value = item.get("value")
        if value is None:
            if key not in previous:
                raise AppError(422, f"{key} needs a value")
            encrypted = previous[key]["value"]
        else:
            if "\n" in value or len(value) > 8192:
                raise AppError(422, f"{key}: values must be one line, up to 8 KB")
            encrypted = encrypt_secret(value, ENV_PURPOSE)
        out.append({"key": key, "value": encrypted, "secret": bool(item.get("secret"))})
    return out


def env_for_display(app: Application) -> list[dict[str, Any]]:
    return [
        {
            "key": e["key"],
            "secret": e["secret"],
            "value": None if e["secret"] else decrypt_secret(e["value"], ENV_PURPOSE),
        }
        for e in app.env or []
    ]


def secret_keys(app: Application) -> list[str]:
    return [e["key"] for e in app.env or [] if e["secret"]]


def env_values(app: Application) -> dict[str, str]:
    """Plain values, only for handing to the agent running a deploy."""
    values = {e["key"]: decrypt_secret(e["value"], ENV_PURPOSE) for e in app.env or []}
    values["PORT"] = str(app.container_port)
    return values


# ---------------------------------------------------------------------------
# Applications
# ---------------------------------------------------------------------------


def list_apps(db: Session) -> list[Application]:
    return list(db.scalars(select(Application).order_by(Application.created_at)))


def get_app(db: Session, app_id: str) -> Application | None:
    return db.get(Application, app_id)


PUBLISHED_RE = re.compile(r":(\d+)->")


def _ports_in_use(server: Server) -> dict[int, str]:
    """Ports the agent last saw in use on the server -> what holds them."""
    inventory = server.inventory or {}
    used: dict[int, str] = {
        int(p): "another program" for p in inventory.get("listening_ports") or []
    }
    for container in inventory.get("containers") or []:
        for port in PUBLISHED_RE.findall(str(container.get("ports") or "")):
            used[int(port)] = f"the container {container.get('name')}"
    return used


def _port_conflict(
    db: Session, server: Server, port: int, app: Application | None = None
) -> str | None:
    other = db.scalar(
        select(Application).where(
            Application.server_id == server.id,
            Application.host_port == port,
            *([Application.id != app.id] if app else []),
        )
    )
    if other:
        return f"Port {port} is already used by {other.name}"
    if app and port == app.host_port:
        return None  # its own running container holds it
    holder = _ports_in_use(server).get(port)
    if holder:
        return f"Port {port} on {server.name} is already used by {holder}"
    return None


def _next_host_port(db: Session, server: Server) -> int:
    used = set(
        db.scalars(
            select(Application.host_port).where(Application.server_id == server.id)
        )
    )
    used |= set(_ports_in_use(server))
    port = FIRST_HOST_PORT
    while port in used:
        port += 1
    return port


def create_app(db: Session, server: Server, data: dict[str, Any]) -> Application:
    name = data["name"]
    if not NAME_RE.match(name):
        raise AppError(
            422, "Use lowercase letters, numbers and dashes, up to 40 characters."
        )
    if db.scalar(select(Application).where(Application.name == name)):
        raise AppError(409, f"An application named {name} already exists")
    if server.enrolled_at is None or server.revoked_at is not None:
        raise AppError(409, "Pick a server with an active agent")
    host_port = data.get("host_port") or _next_host_port(db, server)
    conflict = _port_conflict(db, server, host_port)
    if conflict:
        raise AppError(409, conflict)

    source = data["source"]
    runtime = data.get("runtime") or "docker"
    if runtime != "docker" and source["type"] != "git":
        raise AppError(
            422, f"{RUNTIME_LABEL[runtime]} apps deploy from a Git repository"
        )
    _check_runtime(server, runtime)
    linked: dict[str, Any] | None = None
    if source["type"] == "git" and source.get("repo_id"):
        if not source.get("installation_id"):
            raise AppError(422, "installation_id is required with repo_id")
        try:
            linked = github.get_repository(
                db, source["installation_id"], source["repo_id"]
            )
        except github.GitHubIntegrationError as error:
            raise AppError(error.status_code, error.detail) from None
        source = {**source, "url": linked["clone_url"]}
    elif source["type"] == "git" and not source.get("url"):
        raise AppError(422, "Enter a repository URL or pick a GitHub repository")
    app = Application(
        id=new_id(),
        name=name,
        server_id=server.id,
        runtime=runtime,
        compose_file=data.get("compose_file") if runtime == "compose" else None,
        compose_service=data.get("compose_service") if runtime == "compose" else None,
        source_type=source["type"],
        repo_url=source.get("url"),
        branch=source.get("branch"),
        image=source.get("image"),
        dockerfile=data.get("dockerfile") or "Dockerfile",
        build_context=data.get("build_context") or ".",
        build_command=data.get("build_command"),
        start_command=data.get("start_command"),
        release_command=data.get("release_command"),
        github_installation_id=linked["installation_id"] if linked else None,
        github_repo_id=linked["id"] if linked else None,
        github_repo_full_name=linked["full_name"] if linked else None,
        auto_deploy=bool(linked and data.get("auto_deploy", True)),
        container_port=data["container_port"],
        host_port=host_port,
        health_path=data.get("health_path") or "/",
        health_timeout_seconds=data.get("health_timeout_seconds") or 60,
        cpu_limit=data.get("cpu_limit"),
        memory_limit=data.get("memory_limit"),
        data_path=data.get("data_path") if runtime == "docker" else None,
        private_port=bool(data.get("private_port")) and runtime != "systemd",
        env=encode_env(data.get("env") or [], []),
        workers=clean_workers(runtime, data.get("workers") or []),
    )
    db.add(app)
    db.commit()
    db.refresh(app)
    return app


def update_settings(db: Session, app: Application, data: dict[str, Any]) -> Application:
    """Change how the next deployment runs. Nothing restarts until then."""
    if data.get("host_port") and data["host_port"] != app.host_port:
        server = db.get(Server, app.server_id)
        conflict = server and _port_conflict(db, server, data["host_port"], app)
        if conflict:
            raise AppError(409, conflict)
        app.host_port = data["host_port"]
    for field in (
        "branch",
        "image",
        "dockerfile",
        "build_context",
        "build_command",
        "start_command",
        "release_command",
        "compose_file",
        "compose_service",
        "auto_deploy",
        "container_port",
        "health_path",
        "health_timeout_seconds",
        "cpu_limit",
        "memory_limit",
    ):
        if field in data:
            setattr(app, field, data[field])
    if "data_path" in data and app.runtime == "docker":
        app.data_path = data["data_path"] or None
    if data.get("private_port") is not None and app.runtime != "systemd":
        app.private_port = data["private_port"]
    if "preview_domain" in data and data["preview_domain"] is not None:
        if data["preview_domain"] and app.github_repo_id is None:
            raise AppError(
                422, "Previews need the app to be linked to a GitHub repository"
            )
        app.preview_domain = data["preview_domain"] or None
    if data.get("preview_env") is not None:
        app.preview_env = encode_env(data["preview_env"], app.preview_env or [])
    if data.get("error_ignore") is not None:
        app.error_ignore = list(dict.fromkeys(data["error_ignore"]))
    if data.get("workers") is not None:
        app.workers = clean_workers(app.runtime, data["workers"])
    if "env" in data and data["env"] is not None:
        app.env = encode_env(data["env"], app.env or [])
    db.commit()
    db.refresh(app)
    if "container_port" in data or (app.runtime == "systemd" and "host_port" in data):
        _reapply_proxy(db, app.server_id, app.id)
    return app


def _reapply_proxy(db: Session, server_id: str, app_id: str | None = None) -> None:
    """The proxy points at vp-<app>:<container_port>; keep it in sync."""
    from app.domains import service as domains
    from app.domains.models import Domain

    query = select(Domain).where(Domain.server_id == server_id)
    if app_id:
        query = query.where(Domain.application_id == app_id)
    if db.scalar(query.limit(1)) is None and app_id:
        return
    try:
        domains.apply(db, server_id, "system", "VPSPilot")
    except domains.DomainError:
        pass


# ---------------------------------------------------------------------------
# Deployments
# ---------------------------------------------------------------------------


def _payload(
    app: Application, deployment: Deployment, source: dict[str, Any]
) -> dict[str, Any]:
    payload = {
        "app": app.name,
        "deployment_id": deployment.id,
        "runtime": app.runtime,
        "source": source,
        "dockerfile": app.dockerfile,
        "context": app.build_context,
        "container_port": app.container_port,
        "host_port": app.host_port,
        "health_path": app.health_path,
        "health_timeout": app.health_timeout_seconds,
        "cpus": app.cpu_limit,
        "memory": app.memory_limit,
        "data_path": app.data_path if app.runtime == "docker" else None,
        "private_port": bool(app.private_port),
        "has_env": True,
        "build_command": app.build_command,
        "start_command": app.start_command,
        "release_command": app.release_command,
        "workers": (app.workers or []) if app.runtime == "docker" else [],
    }
    if app.runtime == "compose":
        payload["compose_file"] = app.compose_file
        payload["compose_service"] = app.compose_service
    return payload


def _queue(
    db: Session,
    app: Application,
    deployment: Deployment,
    source: dict[str, Any],
    actor: str,
    label: str,
    request=None,
) -> Deployment:
    from app.servers import moving

    server = db.get(Server, app.server_id)
    try:
        _check_runtime(server, app.runtime)
        _check_workers(server, app)
        if moving.switching(db, app.server_id):
            raise AppError(
                409,
                f"{server.name} is moving to another server right now; deploy "
                "again in a few minutes",
            )
    except AppError:
        db.delete(deployment)
        db.commit()
        raise
    try:
        job, _ = jobs.create(
            db,
            server,
            "app.deploy",
            _payload(app, deployment, source),
            actor,
            label,
            request=request,
        )
    except jobs.JobError as error:
        db.delete(deployment)
        db.commit()
        raise AppError(error.status_code, error.detail) from None
    deployment.job_id = job.id
    deployment.spec = {k: v for k, v in job.payload.items() if k not in ("source",)}
    db.commit()
    db.refresh(deployment)
    return deployment


def deploy(
    db: Session,
    app: Application,
    actor: str,
    label: str,
    trigger: str = "manual",
    ref: str | None = None,
    request=None,
    commit: tuple[str, str] | None = None,
) -> Deployment:
    """Build and release the app's branch (or a specific commit/tag).
    `commit` (sha, message) pre-fills what a push is deploying."""
    if app.source_type == "git":
        requested = ref or app.branch or "main"
        source = {
            "type": "git",
            "url": app.repo_url,
            "ref": requested,
            "auth": app.github_repo_id is not None,
        }
    else:
        requested = ref or app.image
        source = {"type": "image", "image": requested, "pull": True}
    deployment = Deployment(
        id=new_id(),
        application_id=app.id,
        server_id=app.server_id,
        status="queued",
        trigger=trigger,
        requested_ref=requested,
        commit_sha=commit[0] if commit else None,
        commit_message=(commit[1][:300] or None) if commit else None,
        created_by=label[:64],
        spec={},
        created_at=_now(),
    )
    db.add(deployment)
    db.flush()
    return _queue(db, app, deployment, source, actor, label, request)


def deploy_from_push(db: Session, payload: dict[str, Any], request=None) -> int:
    """GitHub push webhook: deploy linked apps tracking the pushed branch."""
    repo_id = (payload.get("repository") or {}).get("id")
    ref = str(payload.get("ref") or "")
    sha = str(payload.get("after") or "")
    if (
        not repo_id
        or not ref.startswith("refs/heads/")
        or payload.get("deleted")
        or not re.match(r"^[0-9a-f]{40}$", sha)
        or set(sha) == {"0"}
    ):
        return 0
    branch = ref.removeprefix("refs/heads/")
    pusher = str((payload.get("pusher") or {}).get("name") or "someone")[:39]
    message = str((payload.get("head_commit") or {}).get("message") or "")
    message = message.splitlines()[0] if message else ""
    label = f"GitHub push by {pusher}"
    queued = 0
    apps = db.scalars(
        select(Application).where(
            Application.github_repo_id == int(repo_id),
            Application.branch == branch,
            Application.auto_deploy.is_(True),
        )
    )
    for app in apps:
        try:
            deployment = deploy(
                db,
                app,
                "github",
                label,
                trigger="push",
                ref=sha,
                request=request,
                commit=(sha, message),
            )
        except AppError as error:
            audit.record(
                db,
                action="app.deploy.push",
                result="failure",
                actor="github",
                actor_label=label,
                target_type="application",
                target_id=app.id,
                target_label=app.name,
                detail=error.detail,
                request=request,
            )
            continue
        audit.record(
            db,
            action="app.deploy.push",
            result="accepted",
            actor="github",
            actor_label=label,
            target_type="application",
            target_id=app.id,
            target_label=app.name,
            detail=f"{branch} @ {sha[:7]} (deployment {deployment.id[:10]})",
            request=request,
        )
        queued += 1
    return queued


LOG_JOB_RETENTION = timedelta(hours=1)


def request_logs(
    db: Session,
    app: Application,
    actor: str,
    label: str,
    lines: int,
    since: str | None,
    request=None,
    worker: str | None = None,
) -> Job:
    """Queue a read of the app's runtime logs (or one worker's). Only the
    first read of a session is audited; follow-ups (with `since`) aren't."""
    server = db.get(Server, app.server_id)
    # Log reads are frequent and disposable: drop old ones.
    old = select(Job.id).where(
        Job.type == "app.logs",
        Job.finished_at.is_not(None),
        Job.finished_at < _now() - LOG_JOB_RETENTION,
    )
    db.execute(delete(JobEvent).where(JobEvent.job_id.in_(old)))
    db.execute(delete(Job).where(Job.id.in_(old)))
    payload: dict[str, Any] = {"app": app.name, "lines": lines}
    if app.runtime != "docker":
        payload["runtime"] = app.runtime
    if app.runtime == "compose":
        if not app.compose_service:
            raise AppError(409, "Deploy the app first")
        payload["service"] = app.compose_service
    if worker:
        if worker not in {w["name"] for w in app.workers or []}:
            raise AppError(404, f"{app.name} has no worker called {worker}")
        payload["worker"] = worker
    if since:
        payload["since"] = since
    try:
        job, _ = jobs.create(
            db,
            server,
            "app.logs",
            payload,
            actor,
            label,
            request=request,
            audited=since is None,
        )
    except jobs.JobError as error:
        raise AppError(error.status_code, error.detail) from None
    return job


def read_logs(db: Session, app: Application, job_id: str) -> dict[str, Any]:
    job = db.get(Job, job_id)
    if job is None or job.type != "app.logs" or job.payload.get("app") != app.name:
        raise AppError(404, "Log request not found")
    out: dict[str, Any] = {
        "status": job.status,
        "error": job.error,
        "state": None,
        "started_at": None,
        "restarts": 0,
        "lines": [],
    }
    if job.status == "succeeded":
        try:
            out.update(json.loads(jobs.job_output(job) or "{}"))
        except ValueError:
            out["error"] = "The agent returned unreadable logs"
    return out


def git_token(db: Session, app: Application) -> str | None:
    """Short-lived read token for a linked GitHub repo, for one deploy."""
    if not (app.github_installation_id and app.github_repo_id):
        return None
    try:
        return github.repo_token(db, app.github_installation_id, app.github_repo_id)
    except github.GitHubIntegrationError:
        return None


def rollback(
    db: Session,
    app: Application,
    target: Deployment,
    actor: str,
    label: str,
    request=None,
) -> Deployment:
    """Release a previous successful deployment's image again (no rebuild)."""
    if (
        target.application_id != app.id
        or target.status != "succeeded"
        or not target.image_ref
    ):
        raise AppError(
            409, "Only successful deployments with an image can be rolled back to"
        )
    if app.current_deployment_id == target.id:
        raise AppError(409, "That deployment is already live")
    deployment = Deployment(
        id=new_id(),
        application_id=app.id,
        server_id=app.server_id,
        status="queued",
        trigger="rollback",
        requested_ref=target.image_ref,
        commit_sha=target.commit_sha,
        commit_message=target.commit_message,
        rollback_of=target.id,
        created_by=label[:64],
        spec={},
        created_at=_now(),
    )
    db.add(deployment)
    db.flush()
    if target.image_ref.startswith("release:"):
        # Native and Compose apps keep their last releases on the server.
        source = {"type": "release", "release": target.image_ref[len("release:") :]}
    else:
        # Images built here are local; registry images may be pulled again.
        pull = app.source_type == "image"
        source = {"type": "image", "image": target.image_ref, "pull": pull}
    return _queue(db, app, deployment, source, actor, label, request)


def list_deployments(
    db: Session,
    app_id: str | None = None,
    limit: int = 30,
    before: str | None = None,
) -> list[Deployment]:
    """Newest first. `before` is the last deployment id of the previous
    page (keyset pagination: stable while new deployments arrive)."""
    jobs.reap(db)
    query = (
        select(Deployment)
        .order_by(Deployment.created_at.desc(), Deployment.id)
        .limit(limit)
    )
    if app_id:
        query = query.where(Deployment.application_id == app_id)
    if before:
        cursor = db.get(Deployment, before)
        if cursor is not None:
            query = query.where(
                or_(
                    Deployment.created_at < cursor.created_at,
                    and_(
                        Deployment.created_at == cursor.created_at,
                        Deployment.id > cursor.id,
                    ),
                )
            )
    return list(db.scalars(query))


def get_deployment(db: Session, deployment_id: str) -> Deployment | None:
    return db.get(Deployment, deployment_id)


def remove_app(
    db: Session, app: Application, actor: str, label: str, request=None
) -> None:
    """Ask the agent to remove the container, then forget the app."""
    for preview in db.scalars(
        select(Application).where(Application.preview_of == app.id)
    ):
        remove_app(db, preview, actor, f"{label} (preview of {app.name})"[:64], request)
    server = db.get(Server, app.server_id)
    if server and server.enrolled_at and not server.revoked_at:
        try:
            jobs.create(
                db,
                server,
                "app.remove",
                {"app": app.name},
                actor,
                label,
                request=request,
            )
        except jobs.JobError:
            pass  # The record is removed regardless; the container may linger.
    from app.domains.models import Domain

    app_domains = list(
        db.scalars(select(Domain).where(Domain.application_id == app.id))
    )
    for domain in app_domains:
        # Redirects to the app's domains go too.
        for other in db.scalars(
            select(Domain).where(Domain.redirect_to == domain.hostname)
        ):
            db.delete(other)
        db.delete(domain)
    had_domains = bool(app_domains)
    server_id = app.server_id
    db.delete(app)
    db.commit()
    if had_domains:
        # Its domains are gone with it; stop serving them.
        _reapply_proxy(db, server_id)


# ---------------------------------------------------------------------------
# Job outcome → deployment
# ---------------------------------------------------------------------------


def on_job_finished(db: Session, job: Job) -> None:
    if job.type != "app.deploy":
        return
    deployment = db.scalar(select(Deployment).where(Deployment.job_id == job.id))
    if deployment is None:
        return
    deployment.finished_at = job.finished_at or _now()
    result = job.result or {}
    if result.get("build_plan"):
        # How it was built (Dockerfile or the detected stack), for display.
        deployment.spec = {
            **(deployment.spec or {}),
            "build_plan": str(result["build_plan"])[:120],
        }

    if job.status == "succeeded":
        deployment.status = "succeeded"
        deployment.commit_sha = result.get("commit_sha") or deployment.commit_sha
        deployment.commit_message = (
            result.get("commit_message") or deployment.commit_message or ""
        )[:300] or None
        deployment.image_ref = result.get("image_ref") or deployment.requested_ref
    else:
        deployment.status = "canceled" if job.status == "canceled" else "failed"
        deployment.error = job.error or f"Job {job.status}"
    app = db.get(Application, deployment.application_id)
    if app is None:
        return
    if deployment.status in ("succeeded", "failed"):
        # Before promoting, so a failure can tell whether an older version
        # is still live.
        notifications.deployment_finished(
            db, deployment, app, db.get(Server, app.server_id)
        )
    if deployment.status == "succeeded":
        app.current_deployment_id = deployment.id
        service = result.get("public_service")
        if app.runtime == "compose" and not app.compose_service and service:
            # The agent picked the only service; remember it for logs/alerts.
            app.compose_service = str(service)[:63]


jobs.on_finished.append(on_job_finished)


def job_for(db: Session, deployment: Deployment) -> Job | None:
    return db.get(Job, deployment.job_id) if deployment.job_id else None


# ---------------------------------------------------------------------------
# Request metrics (from the proxy's access log)
# ---------------------------------------------------------------------------

REQUEST_RETENTION = timedelta(days=7)


def store_requests(db: Session, server: Server, rows: list[dict[str, Any]]) -> int:
    """Add per-minute counts for the server's domains (rows for hosts it
    doesn't serve are ignored). A minute split across two reads is merged."""
    from app.domains.models import Domain
    from app.servers import moving

    # Visitors a moved server still passes on aren't its own.
    rows = moving.forwarded(db, server, rows)

    domains = {
        d.hostname: d
        for d in db.scalars(select(Domain).where(Domain.server_id == server.id))
    }
    stored = 0
    for row in rows:
        domain = domains.get(row["host"])
        if domain is None:
            continue
        minute = datetime.fromtimestamp(row["minute"], UTC)
        existing = db.scalar(
            select(RequestMetric).where(
                RequestMetric.host == row["host"], RequestMetric.minute == minute
            )
        )
        if existing is None:
            existing = RequestMetric(
                server_id=server.id,
                host=row["host"],
                application_id=domain.application_id,
                minute=minute,
                requests=0, s2xx=0, s3xx=0, s4xx=0, s5xx=0, bytes=0,
                p50_ms=0.0, p95_ms=0.0,
            )  # fmt: skip
            db.add(existing)
        for field in ("requests", "s2xx", "s3xx", "s4xx", "s5xx", "bytes"):
            setattr(existing, field, (getattr(existing, field) or 0) + row[field])
        # Percentiles can't be merged exactly; keep the worse one.
        existing.p50_ms = max(existing.p50_ms or 0, row["p50_ms"])
        existing.p95_ms = max(existing.p95_ms or 0, row["p95_ms"])
        stored += 1
    db.execute(
        delete(RequestMetric)
        .where(RequestMetric.minute < _now() - REQUEST_RETENTION)
        .execution_options(synchronize_session=False)
    )
    db.commit()
    return stored


ERROR_PURPOSE = "app-errors"


def store_app_errors(db: Session, server: Server, rows: list[dict[str, Any]]) -> int:
    """Add per-minute error counts for the server's apps (rows for names it
    doesn't run are ignored). A minute split across two reads is merged and
    keeps the latest error line."""
    apps = {
        a.name: a
        for a in db.scalars(
            select(Application).where(Application.server_id == server.id)
        )
    }
    stored = 0
    for row in rows:
        app = apps.get(row["app"])
        if app is None or row["errors"] <= 0:
            continue
        minute = datetime.fromtimestamp(row["minute"], UTC)
        existing = db.scalar(
            select(AppErrorMetric).where(
                AppErrorMetric.application_id == app.id, AppErrorMetric.minute == minute
            )
        )
        if existing is None:
            existing = AppErrorMetric(application_id=app.id, minute=minute, errors=0)
            db.add(existing)
        existing.errors = (existing.errors or 0) + row["errors"]
        if row.get("sample"):
            existing.sample = encrypt_secret(row["sample"], ERROR_PURPOSE)
        for group in row.get("groups") or []:
            _store_group(db, app, minute, group)
        stored += 1
    db.execute(
        delete(AppErrorMetric)
        .where(AppErrorMetric.minute < _now() - REQUEST_RETENTION)
        .execution_options(synchronize_session=False)
    )
    db.commit()
    return stored


GROUP_DAYS = 14


def _store_group(
    db: Session, app: Application, minute: datetime, data: dict[str, Any]
) -> None:
    group = db.scalar(
        select(ErrorGroup).where(
            ErrorGroup.application_id == app.id,
            ErrorGroup.fingerprint == data["fp"],
        )
    )
    if group is None:
        group = ErrorGroup(
            id=new_id(),
            application_id=app.id,
            fingerprint=data["fp"],
            total=0,
            daily={},
            first_seen=minute,
            last_seen=minute,
            ignored=False,
            sample=encrypt_secret(data.get("sample") or "", ERROR_PURPOSE),
        )
        db.add(group)
        db.flush()
    group.total = (group.total or 0) + data["count"]
    day = minute.date().isoformat()
    daily = dict(group.daily or {})
    daily[day] = daily.get(day, 0) + data["count"]
    oldest = (minute - timedelta(days=GROUP_DAYS)).date().isoformat()
    group.daily = {k: v for k, v in daily.items() if k > oldest}
    if data.get("sample"):
        group.sample = encrypt_secret(data["sample"], ERROR_PURPOSE)
    last = (
        group.last_seen
        if group.last_seen.tzinfo
        else group.last_seen.replace(tzinfo=UTC)
    )
    group.last_seen = max(last, minute)


def error_groups(db: Session, app: Application) -> list[dict[str, Any]]:
    now = _now()
    days = [
        (now - timedelta(days=i)).date().isoformat()
        for i in range(GROUP_DAYS - 1, -1, -1)
    ]
    out = []
    for group in db.scalars(
        select(ErrorGroup)
        .where(ErrorGroup.application_id == app.id)
        .order_by(ErrorGroup.last_seen.desc())
        .limit(100)
    ):
        daily = group.daily or {}
        out.append(
            {
                "id": group.id,
                "fingerprint": group.fingerprint,
                "sample": decrypt_secret(group.sample, ERROR_PURPOSE)
                if group.sample
                else "",
                "total": group.total,
                "today": daily.get(days[-1], 0),
                "days": [daily.get(d, 0) for d in days],
                "first_seen": group.first_seen,
                "last_seen": group.last_seen,
                "ignored": group.ignored,
            }
        )
    return out


def ignored_fingerprints(db: Session, app_ids: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for app_id, fp in db.execute(
        select(ErrorGroup.application_id, ErrorGroup.fingerprint).where(
            ErrorGroup.application_id.in_(app_ids), ErrorGroup.ignored.is_(True)
        )
    ):
        out.setdefault(app_id, []).append(f"fp:{fp}")
    return out


def recent_errors(db: Session, app_id: str, since: datetime) -> tuple[int, str | None]:
    """Error lines an app logged since `since`, and the latest one."""
    rows = list(
        db.scalars(
            select(AppErrorMetric)
            .where(
                AppErrorMetric.application_id == app_id,
                AppErrorMetric.minute >= since.replace(second=0, microsecond=0),
            )
            .order_by(AppErrorMetric.minute)
        )
    )
    latest = next((r.sample for r in reversed(rows) if r.sample), None)
    return sum(r.errors for r in rows), (
        decrypt_secret(latest, ERROR_PURPOSE) if latest else None
    )


def store_usage(db: Session, server: Server, rows: list[dict[str, Any]]) -> int:
    """CPU and memory per app on this server (rows for other names are ignored)."""
    apps = {
        a.name: a
        for a in db.scalars(
            select(Application).where(Application.server_id == server.id)
        )
    }
    now = _now()
    stored = 0
    for row in rows:
        app = apps.get(row["app"])
        if app is None:
            continue
        db.add(
            AppUsageSample(
                application_id=app.id,
                ts=now,
                cpu_percent=row["cpu_percent"],
                memory_bytes=row["memory_bytes"],
            )
        )
        stored += 1
    db.execute(
        delete(AppUsageSample)
        .where(AppUsageSample.ts < now - REQUEST_RETENTION)
        .execution_options(synchronize_session=False)
    )
    db.commit()
    return stored


def usage_series(
    db: Session, app: Application, range_key: str, points: int = 60
) -> dict[str, Any]:
    span = REQUEST_RANGES[range_key]
    since = _now() - span
    rows = list(
        db.scalars(
            select(AppUsageSample)
            .where(AppUsageSample.application_id == app.id, AppUsageSample.ts >= since)
            .order_by(AppUsageSample.ts)
        )
    )
    step = span / points
    buckets: list[list[AppUsageSample]] = [[] for _ in range(points)]
    for row in rows:
        ts = row.ts if row.ts.tzinfo else row.ts.replace(tzinfo=UTC)
        buckets[min(points - 1, int((ts - since) / step))].append(row)
    out = []
    for i, bucket in enumerate(buckets):
        out.append(
            {
                "ts": since + step * i,
                "cpu_percent": round(
                    sum(r.cpu_percent for r in bucket) / len(bucket), 2
                )
                if bucket
                else None,
                "memory_bytes": int(sum(r.memory_bytes for r in bucket) / len(bucket))
                if bucket
                else None,
            }
        )
    latest = rows[-1] if rows else None
    return {
        "range": range_key,
        "points": out,
        "cpu_percent": latest.cpu_percent if latest else None,
        "memory_bytes": latest.memory_bytes if latest else None,
        "peak_memory_bytes": max((r.memory_bytes for r in rows), default=None),
        "memory_limit": app.memory_limit,
    }


REQUEST_RANGES = {
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
}


def request_series(
    db: Session, app: Application, range_key: str, points: int = 60
) -> dict[str, Any]:
    span = REQUEST_RANGES[range_key]
    since = _now() - span
    rows = list(
        db.scalars(
            select(RequestMetric)
            .where(
                RequestMetric.application_id == app.id, RequestMetric.minute >= since
            )
            .order_by(RequestMetric.minute)
        )
    )
    bucket = span / points
    series: list[dict[str, Any]] = []
    for i in range(points):
        start = since + bucket * i
        series.append(
            {"ts": (start + bucket).isoformat(), "requests": 0, "s4xx": 0, "s5xx": 0,
             "p95_ms": 0.0, "bytes": 0}
        )  # fmt: skip
    totals = {"requests": 0, "s2xx": 0, "s3xx": 0, "s4xx": 0, "s5xx": 0, "bytes": 0}
    p95: list[float] = []
    for row in rows:
        minute = row.minute if row.minute.tzinfo else row.minute.replace(tzinfo=UTC)
        point = series[min(points - 1, int((minute - since) / bucket))]
        point["requests"] += row.requests
        point["s4xx"] += row.s4xx
        point["s5xx"] += row.s5xx
        point["bytes"] += row.bytes
        point["p95_ms"] = max(point["p95_ms"], row.p95_ms)
        for field in totals:
            totals[field] += getattr(row, field)
        p95.append(row.p95_ms)
    minutes = span.total_seconds() / 60
    return {
        "points": series,
        "totals": {
            **totals,
            "per_minute": round(totals["requests"] / minutes, 2),
            "error_rate": round(totals["s5xx"] / totals["requests"], 4)
            if totals["requests"]
            else 0,
            "p95_ms": round(sorted(p95)[int(0.95 * (len(p95) - 1))], 2)
            if p95
            else None,
        },
        "hosts": sorted({r.host for r in rows}),
    }
