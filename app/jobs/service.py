"""Durable jobs: created by the owner, claimed and run by the target agent."""

from datetime import UTC, datetime, timedelta

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit import service as audit
from app.core.security import decrypt_or_plain, encrypt_secret, new_id
from app.jobs import types
from app.jobs.models import Job, JobEvent
from app.servers.models import Server

OUTPUT_PURPOSE = "job-output"


def job_output(job: Job) -> str | None:
    return decrypt_or_plain(job.output, OUTPUT_PURPOSE)


QUEUE_TTL = timedelta(minutes=10)  # unclaimed jobs expire
RUN_TIMEOUT = timedelta(minutes=5)  # claimed jobs must finish in time
# Builds take longer than service actions.
RUN_TIMEOUTS = {
    "app.deploy": timedelta(minutes=25),
    "db.create": timedelta(minutes=15),
    "backup.create": timedelta(hours=3),
    "backup.restore": timedelta(hours=3),
    "backup.files": timedelta(hours=3),
    "backup.files_restore": timedelta(hours=3),
    "os.upgrade": timedelta(minutes=50),
    "app.exec": timedelta(hours=6, minutes=5),
    "disk.cleanup": timedelta(minutes=30),
    "apps.audit": timedelta(minutes=20),
    "move.pack": timedelta(hours=3),
    "move.unpack": timedelta(hours=3),
    "move.apps": timedelta(minutes=10),
}
LONGEST_TIMEOUT = max([RUN_TIMEOUT, *RUN_TIMEOUTS.values()])
# Job types older agents don't know: refuse them with a clear message.
NEEDS_AGENT = {
    "backup.files": (1, 1, 4),
    "backup.files_restore": (1, 1, 4),
    "os.upgrade": (1, 1, 4),
    "os.reboot": (1, 1, 4),
    "app.exec": (1, 1, 4),
    "disk.usage": (1, 1, 5),
    "disk.cleanup": (1, 1, 5),
    "security.check": (1, 1, 5),
    "firewall.apply": (1, 1, 5),
    "security.auto_updates": (1, 1, 5),
    "logs.search": (1, 1, 5),
    "apps.audit": (1, 1, 7),
    "move.pack": (1, 1, 11),
    "move.unpack": (1, 1, 11),
    "move.apps": (1, 1, 11),
}


def _agent_at_least(server: Server, needed: tuple[int, ...]) -> bool:
    try:
        have = tuple(int(p) for p in (server.agent_version or "0").split(".")[:3])
    except ValueError:
        return False
    return have >= needed


MAX_OUTPUT = 64 * 1024
MAX_EVENTS_PER_JOB = 500
READ_ONLY_TYPES = {
    "apps.audit",
    "logs.search",
    "disk.usage",
    "security.check",
    "app.logs",
    "logs.read",
    "db.query",
    "db.explore",
    "db.redis",
    "proxy.status",
}


class JobError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _now() -> datetime:
    return datetime.now(UTC)


# Called with (db, job) whenever a job reaches a final state, so features that
# own a job (deployments) can update their records. Registered at import.
on_finished: list = []
# Run after every on_finished hook, for workflows that chain jobs (moving an
# app) and need the records those hooks update.
after_finished: list = []


def _finished(db: Session, job: Job) -> None:
    for hook in on_finished:
        hook(db, job)
    db.flush()
    for hook in after_finished:
        hook(db, job)


def reap(db: Session) -> None:
    """Expire unclaimed jobs past their deadline and fail stuck ones."""
    now = _now()
    for job in db.scalars(
        select(Job).where(Job.status == "queued", Job.expires_at < now)
    ):
        job.status = "expired"
        job.finished_at = now
        job.error = "Not picked up in time"
        _finished(db, job)
    stuck = db.scalars(
        select(Job).where(Job.status == "running", Job.claimed_at < now - RUN_TIMEOUT)
    )
    for job in stuck:
        limit = RUN_TIMEOUTS.get(job.type, RUN_TIMEOUT)
        claimed = (
            job.claimed_at
            if job.claimed_at.tzinfo
            else job.claimed_at.replace(tzinfo=UTC)
        )
        if claimed < now - limit:
            job.status = "failed"
            job.finished_at = now
            job.error = "Timed out on the server"
            _finished(db, job)
    db.commit()


def create(
    db: Session,
    server: Server,
    job_type: str,
    payload: dict,
    actor: str,
    actor_label: str,
    idempotency_key: str | None = None,
    request=None,
    audited: bool = True,
) -> tuple[Job, bool]:
    """Queue a job. Returns (job, created); an existing job is returned when
    the idempotency key was already used for this server."""
    if server.revoked_at is not None or server.enrolled_at is None:
        raise JobError(409, "This server has no active agent")
    needed = NEEDS_AGENT.get(job_type)
    if needed and not _agent_at_least(server, needed):
        raise JobError(
            409,
            f"{server.name}'s agent ({server.agent_version or 'unknown'}) can't do "
            f"this yet. Upgrade it to {'.'.join(map(str, needed))} or later from "
            "the server's page.",
        )
    try:
        clean = types.validate(job_type, payload)
    except types.PolicyError as error:
        audit.record(
            db,
            action=f"job.{job_type}",
            result="rejected",
            actor=actor,
            actor_label=actor_label,
            target_type="server",
            target_id=server.id,
            target_label=server.name,
            detail=str(error),
            request=request,
        )
        raise JobError(403, str(error)) from None
    except ValidationError as error:
        raise JobError(422, error.errors()[0]["msg"]) from None

    if idempotency_key:
        existing = db.scalar(
            select(Job).where(
                Job.server_id == server.id, Job.idempotency_key == idempotency_key
            )
        )
        if existing:
            return existing, False

    job = Job(
        id=new_id(),
        server_id=server.id,
        type=job_type,
        payload=clean,
        status="queued",
        idempotency_key=idempotency_key,
        created_by=actor,
        correlation_id=new_id(),
        # Explicit (microseconds): jobs queued together run in order.
        created_at=_now(),
        expires_at=_now() + QUEUE_TTL,
    )
    db.add(job)
    if not audited:
        # Read-only polling (e.g. following logs): the first request is
        # audited by the caller, the refreshes aren't.
        db.commit()
        db.refresh(job)
        return job, True
    audit.record(
        db,
        action=f"job.{job_type}",
        result="accepted",
        actor=actor,
        actor_label=actor_label,
        target_type="server",
        target_id=server.id,
        target_label=server.name,
        detail=_describe(job_type, clean),
        correlation_id=job.correlation_id,
        request=request,
        meta={"job_id": job.id},
        commit=False,
    )
    db.commit()
    db.refresh(job)
    return job, True


def _describe(job_type: str, payload: dict) -> str:
    target = payload.get("unit") or payload.get("container") or payload.get("app") or ""
    return f"{job_type} {target}".strip()


def get(db: Session, job_id: str) -> Job | None:
    return db.get(Job, job_id)


def list_jobs(db: Session, server_id: str | None = None, limit: int = 30) -> list[Job]:
    reap(db)
    # Log reads are polled every few seconds; they'd drown the activity list.
    query = (
        select(Job)
        # Database reads (queries, browsing) are as frequent as log reads.
        .where(Job.type.not_in(READ_ONLY_TYPES))
        .order_by(Job.created_at.desc(), Job.id)
        .limit(limit)
    )
    if server_id:
        query = query.where(Job.server_id == server_id)
    return list(db.scalars(query))


def events(db: Session, job_id: str) -> list[JobEvent]:
    return list(
        db.scalars(
            select(JobEvent).where(JobEvent.job_id == job_id).order_by(JobEvent.id)
        )
    )


def cancel(db: Session, job: Job) -> Job:
    if job.status != "queued":
        raise JobError(
            409, f"Only queued jobs can be canceled (this one is {job.status})"
        )
    job.status = "canceled"
    job.finished_at = _now()
    _finished(db, job)
    db.commit()
    db.refresh(job)
    return job


# ---------------------------------------------------------------------------
# Agent side
# ---------------------------------------------------------------------------


def claim(db: Session, server: Server) -> Job | None:
    """Hand the oldest queued job for this server to its agent."""
    reap(db)
    job = db.scalar(
        select(Job)
        .where(Job.server_id == server.id, Job.status == "queued")
        .order_by(Job.created_at, Job.id)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if job is None:
        return None
    job.status = "running"
    job.claimed_at = _now()
    job.attempts += 1
    db.commit()
    db.refresh(job)
    return job


def pending_count(db: Session, server: Server) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(Job)
            .where(Job.server_id == server.id, Job.status == "queued")
        )
        or 0
    )


def _owned_running(db: Session, server: Server, job_id: str) -> Job:
    job = db.get(Job, job_id)
    # Jobs are bound to their server: another agent can't touch them.
    if job is None or job.server_id != server.id:
        raise JobError(404, "Job not found")
    if job.status != "running":
        raise JobError(409, f"Job is {job.status}")
    return job


def add_events(db: Session, server: Server, job_id: str, items: list[dict]) -> int:
    job = _owned_running(db, server, job_id)
    existing = (
        db.scalar(
            select(func.count()).select_from(JobEvent).where(JobEvent.job_id == job.id)
        )
        or 0
    )
    room = max(0, MAX_EVENTS_PER_JOB - existing)
    for item in items[:room]:
        db.add(JobEvent(job_id=job.id, level=item["level"], message=item["message"]))
    db.commit()
    return min(len(items), room)


def complete(
    db: Session,
    server: Server,
    job_id: str,
    succeeded: bool,
    exit_code: int | None,
    output: str,
    error: str | None,
    result: dict | None = None,
) -> Job:
    job = _owned_running(db, server, job_id)
    job.status = "succeeded" if succeeded else "failed"
    job.finished_at = _now()
    job.exit_code = exit_code
    # Output is whatever the command printed (logs can contain secrets), so
    # it is encrypted at rest; read it back with job_output().
    job.output = (
        encrypt_secret(output[-MAX_OUTPUT:], OUTPUT_PURPOSE) if output else None
    )
    job.error = (error or "")[:500] or None
    job.result = result or {}
    _finished(db, job)
    if job.type in READ_ONLY_TYPES:
        # Polled reads (logs, browsing): the request is audited, not every
        # completion, or the audit log would fill with refreshes.
        db.commit()
        db.refresh(job)
        return job
    audit.record(
        db,
        action=f"job.{job.type}",
        result="success" if succeeded else "failure",
        actor=f"agent:{server.id}",
        actor_label=server.name,
        target_type="server",
        target_id=server.id,
        target_label=server.name,
        detail=_describe(job.type, job.payload)
        + ("" if succeeded else f": {job.error or 'failed'}"),
        correlation_id=job.correlation_id,
        meta={"job_id": job.id, "exit_code": exit_code},
        commit=False,
    )
    db.commit()
    db.refresh(job)
    return job
