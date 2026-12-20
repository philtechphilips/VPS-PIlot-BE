from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    TIMESTAMP,
    BigInteger,
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    false,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class Application(Base):
    """An app deployed to one server as a Docker container."""

    __tablename__ = "applications"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    # Also the container and image name on the server, so it's a strict slug.
    name: Mapped[str] = mapped_column(String(40), unique=True)
    server_id: Mapped[str] = mapped_column(
        ForeignKey("servers.id", ondelete="CASCADE"), index=True
    )
    # docker | systemd (native Node.js/Python releases) | compose
    runtime: Mapped[str] = mapped_column(String(16), server_default="docker")

    # Source: a Git repository built with a Dockerfile, or a prebuilt image.
    source_type: Mapped[str] = mapped_column(String(8))  # "git" | "image"
    repo_url: Mapped[str | None] = mapped_column(String(500))
    branch: Mapped[str | None] = mapped_column(String(200))
    dockerfile: Mapped[str] = mapped_column(String(200), server_default="Dockerfile")
    build_context: Mapped[str] = mapped_column(String(200), server_default=".")
    image: Mapped[str | None] = mapped_column(String(300))
    # Only used when the repository has no Dockerfile (detected builds).
    build_command: Mapped[str | None] = mapped_column(String(500))
    start_command: Mapped[str | None] = mapped_column(String(500))
    # Run with the new version before it takes traffic (e.g. migrations).
    release_command: Mapped[str | None] = mapped_column(String(500))
    # Compose apps: the file (found automatically when empty) and the service
    # that receives traffic (needed when there's more than one).
    compose_file: Mapped[str | None] = mapped_column(String(200))
    compose_service: Mapped[str | None] = mapped_column(String(63))
    # Linked GitHub repository (via the GitHub App), for private clones and
    # deploy-on-push.
    github_installation_id: Mapped[int | None] = mapped_column(BigInteger)
    github_repo_id: Mapped[int | None] = mapped_column(BigInteger, index=True)
    github_repo_full_name: Mapped[str | None] = mapped_column(String(200))
    auto_deploy: Mapped[bool] = mapped_column(Boolean, server_default="false")
    # Redeploy the live version weekly so base images and OS packages pick up
    # security fixes (security.service.rebuild_due).
    auto_rebuild: Mapped[bool] = mapped_column(Boolean, server_default=false())

    container_port: Mapped[int]
    host_port: Mapped[int]
    health_path: Mapped[str] = mapped_column(String(200), server_default="/")
    health_timeout_seconds: Mapped[int] = mapped_column(server_default="60")
    cpu_limit: Mapped[str | None] = mapped_column(String(16))  # e.g. "1.0"
    memory_limit: Mapped[str | None] = mapped_column(String(16))  # e.g. "512m"
    # Docker apps: the folder inside the container kept across deploys (the
    # vp-<app>-data volume), e.g. /app/uploads. Backed up with the app.
    data_path: Mapped[str | None] = mapped_column(String(200))
    # Publish the host port on 127.0.0.1 only (Docker, Compose): reachable
    # through the app's domains, not directly from the internet.
    private_port: Mapped[bool] = mapped_column(Boolean, server_default="false")
    # Error lines containing any of these (case-insensitive) aren't counted
    # by the agent for the App logging errors rule.
    error_ignore: Mapped[list[str]] = mapped_column(JSON, default=list)
    # Docker apps: [{"name", "command"}] run beside the web container from
    # the same image (queue workers, the scheduler...). Restarted each deploy.
    workers: Mapped[list[dict[str, str]]] = mapped_column(JSON, default=list)
    # Preview deployments: each same-repo pull request gets its own copy at
    # pr-<n>.<preview_domain>, with preview_env overriding the app's env.
    preview_domain: Mapped[str | None] = mapped_column(String(200))
    preview_env: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    # Set on a preview: the app it previews, and the pull request number.
    preview_of: Mapped[str | None] = mapped_column(
        ForeignKey("applications.id", ondelete="SET NULL"), index=True
    )
    preview_pr: Mapped[int | None]

    # [{"key": ..., "value": <encrypted>, "secret": bool}], see apps.service
    env: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)

    current_deployment_id: Mapped[str | None] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=func.now()
    )


class Deployment(Base):
    """One release attempt. Successful ones keep their image for rollback."""

    __tablename__ = "deployments"
    __table_args__ = (
        Index(
            "deployments_application_id_created_at_idx", "application_id", "created_at"
        ),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    application_id: Mapped[str] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE")
    )
    server_id: Mapped[str] = mapped_column(String(32))
    job_id: Mapped[str | None] = mapped_column(String(32))
    # queued | running | succeeded | failed | canceled
    status: Mapped[str] = mapped_column(String(16), server_default="queued")
    trigger: Mapped[str] = mapped_column(String(16))  # create | manual | rollback
    # What was requested and what was actually deployed
    requested_ref: Mapped[str | None] = mapped_column(String(200))
    commit_sha: Mapped[str | None] = mapped_column(String(40))
    commit_message: Mapped[str | None] = mapped_column(String(300))
    image_ref: Mapped[str | None] = mapped_column(String(300))
    rollback_of: Mapped[str | None] = mapped_column(String(32))
    error: Mapped[str | None] = mapped_column(String(500))
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=func.now()
    )
    finished_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True))
    # Snapshot of how it was run (ports, health check) for the record
    spec: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    notes: Mapped[str | None] = mapped_column(Text)


class RequestMetric(Base):
    """Requests to one site in one minute, from the proxy's access log."""

    __tablename__ = "request_metrics"
    __table_args__ = (
        Index("request_metrics_host_minute_idx", "host", "minute", unique=True),
        Index("request_metrics_application_id_minute_idx", "application_id", "minute"),
    )

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True
    )
    server_id: Mapped[str] = mapped_column(String(32))
    host: Mapped[str] = mapped_column(String(253))
    application_id: Mapped[str | None] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE")
    )
    minute: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True))
    requests: Mapped[int]
    s2xx: Mapped[int]
    s3xx: Mapped[int]
    s4xx: Mapped[int]
    s5xx: Mapped[int]
    bytes: Mapped[int] = mapped_column(BigInteger)
    p50_ms: Mapped[float] = mapped_column(Float)
    p95_ms: Mapped[float] = mapped_column(Float)


class AppErrorMetric(Base):
    """Error lines one app logged in one minute, with the latest one."""

    __tablename__ = "app_error_metrics"
    __table_args__ = (
        Index(
            "app_error_metrics_application_id_minute_idx",
            "application_id",
            "minute",
            unique=True,
        ),
    )

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True
    )
    application_id: Mapped[str] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE")
    )
    minute: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True))
    errors: Mapped[int]
    # The latest error line, secrets masked by the agent; encrypted at rest.
    sample: Mapped[str | None] = mapped_column(Text)


class AppCronJob(Base):
    """A command run inside an app on a cron schedule (see apps.crons)."""

    __tablename__ = "app_cron_jobs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    application_id: Mapped[str] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(60))
    schedule: Mapped[str] = mapped_column(String(100))  # 5-field cron or @daily
    timezone: Mapped[str] = mapped_column(String(64), server_default="UTC")
    command: Mapped[str] = mapped_column(String(500))
    enabled: Mapped[bool] = mapped_column(Boolean, server_default="true")
    timeout_minutes: Mapped[int] = mapped_column(server_default="60")
    next_run_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True))
    last_run_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True))
    # running | succeeded | failed | skipped
    last_status: Mapped[str | None] = mapped_column(String(16))
    last_error: Mapped[str | None] = mapped_column(String(300))
    last_job_id: Mapped[str | None] = mapped_column(String(32))
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=func.now()
    )


class AppUsageSample(Base):
    """An app's CPU and memory at one moment (reported once a minute)."""

    __tablename__ = "app_usage_samples"
    __table_args__ = (
        Index("app_usage_samples_application_id_ts_idx", "application_id", "ts"),
    )

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True
    )
    application_id: Mapped[str] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE")
    )
    ts: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True))
    cpu_percent: Mapped[float] = mapped_column(Float)
    memory_bytes: Mapped[int] = mapped_column(BigInteger)


class ErrorGroup(Base):
    """Error lines of one app that are the same bug (same fingerprint)."""

    __tablename__ = "error_groups"
    __table_args__ = (
        Index(
            "error_groups_application_id_fingerprint_idx",
            "application_id",
            "fingerprint",
            unique=True,
        ),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    application_id: Mapped[str] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE")
    )
    fingerprint: Mapped[str] = mapped_column(String(16))
    sample: Mapped[str] = mapped_column(Text)  # latest line, encrypted
    total: Mapped[int] = mapped_column(BigInteger)
    # {"2026-10-24": 12, ...}, the last 14 days
    daily: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)
    first_seen: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True))
    # Ignored groups are left out by the agent (and so by alerts).
    ignored: Mapped[bool] = mapped_column(Boolean, server_default="false")


class AppMove(Base):
    """Moving an app to another server (see apps.moves). The old copy keeps
    serving until the move is finished."""

    __tablename__ = "app_moves"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    application_id: Mapped[str] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"), index=True
    )
    source_server_id: Mapped[str] = mapped_column(String(32))
    target_server_id: Mapped[str] = mapped_column(String(32))
    # running | waiting_dns | done | failed | canceled
    status: Mapped[str] = mapped_column(String(16))
    # files | databases | deploy | restore | domains | dns | finished
    step: Mapped[str] = mapped_column(String(16))
    include_files: Mapped[bool] = mapped_column(Boolean)
    state: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(String(500))
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), server_default=func.now()
    )
    finished_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True))
