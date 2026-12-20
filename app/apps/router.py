from typing import Annotated, Literal, NoReturn

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import select

from app.apps import previews, service
from app.apps.models import Application, Deployment
from app.apps.schemas import (
    AppCreate,
    AppOut,
    AppUpdate,
    DeploymentDetail,
    DeploymentOut,
    DeployRequest,
    EnvOut,
    LogsOut,
    LogsRequest,
)
from app.audit import service as audit
from app.auth.dependencies import AdminUser, ReaderUser
from app.core.database import DbSession
from app.jobs import service as jobs
from app.servers.models import Server

router = APIRouter(prefix="/api/v1", tags=["Applications"])


def _raise(error: service.AppError) -> NoReturn:
    raise HTTPException(status_code=error.status_code, detail=error.detail)


def _deployment_out(db, d: Deployment, app: Application | None = None) -> DeploymentOut:
    app = app or db.get(Application, d.application_id)
    return DeploymentOut(
        **{k: getattr(d, k) for k in DeploymentOut.model_fields if hasattr(d, k)},
        app_name=app.name if app else None,
        is_current=bool(app and app.current_deployment_id == d.id),
    )


def _app_out(db, app: Application) -> AppOut:
    server = db.get(Server, app.server_id)
    current = (
        db.get(Deployment, app.current_deployment_id)
        if app.current_deployment_id
        else None
    )
    latest = db.scalar(
        select(Deployment)
        .where(Deployment.application_id == app.id)
        .order_by(Deployment.created_at.desc(), Deployment.id)
        .limit(1)
    )
    return AppOut(
        id=app.id,
        name=app.name,
        server_id=app.server_id,
        server_name=server.name if server else None,
        runtime=app.runtime,
        compose_file=app.compose_file,
        compose_service=app.compose_service,
        source_type=app.source_type,  # type: ignore[arg-type]
        repo_url=app.repo_url,
        github_repo=app.github_repo_full_name,
        auto_deploy=app.auto_deploy and app.github_repo_id is not None,
        branch=app.branch,
        image=app.image,
        dockerfile=app.dockerfile,
        build_context=app.build_context,
        build_command=app.build_command,
        start_command=app.start_command,
        release_command=app.release_command,
        container_port=app.container_port,
        host_port=app.host_port,
        health_path=app.health_path,
        health_timeout_seconds=app.health_timeout_seconds,
        cpu_limit=app.cpu_limit,
        memory_limit=app.memory_limit,
        data_path=app.data_path,
        private_port=bool(app.private_port),
        error_ignore=app.error_ignore or [],
        workers=app.workers or [],
        preview_domain=app.preview_domain,
        preview_env=[
            EnvOut(
                key=e["key"],
                secret=e["secret"],
                value=None
                if e["secret"]
                else service.decrypt_secret(e["value"], service.ENV_PURPOSE),
            )
            for e in app.preview_env or []
        ],
        preview_of=app.preview_of,
        preview_pr=app.preview_pr,
        previews=[
            {"id": p.id, "name": p.name, "pr": p.preview_pr}
            for p in previews.list_for(db, app)
        ]
        if app.preview_domain
        else [],
        env=[EnvOut(**e) for e in service.env_for_display(app)],
        # What the agent detected, e.g. "Laravel 13 · PHP 8.4": live first.
        build_plan=next(
            (
                (d.spec or {}).get("build_plan")
                for d in (current, latest)
                if d and (d.spec or {}).get("build_plan")
            ),
            None,
        ),
        current_deployment=_deployment_out(db, current, app) if current else None,
        latest_deployment=_deployment_out(db, latest, app) if latest else None,
        created_at=app.created_at,
    )


def _get_app(db, app_id: str) -> Application:
    app = service.get_app(db, app_id)
    if app is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Application not found")
    return app


@router.get("/applications", response_model=list[AppOut])
def list_apps(db: DbSession, _: AdminUser):
    jobs.reap(db)
    return [_app_out(db, a) for a in service.list_apps(db)]


@router.post(
    "/applications", response_model=AppOut, status_code=status.HTTP_201_CREATED
)
def create_app(body: AppCreate, request: Request, db: DbSession, user: AdminUser):
    server = db.get(Server, body.server_id)
    if server is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Server not found")
    data = body.model_dump()
    data["source"] = body.source.model_dump()
    actor, label = audit.user_actor(user)
    try:
        app = service.create_app(db, server, data)
        audit.record(
            db,
            action="app.create",
            result="success",
            actor=actor,
            actor_label=label,
            target_type="application",
            target_id=app.id,
            target_label=app.name,
            detail=f"on {server.name}",
            request=request,
        )
        if body.deploy:
            service.deploy(db, app, actor, label, trigger="create", request=request)
    except service.AppError as error:
        _raise(error)
    return _app_out(db, app)


@router.get("/applications/{app_id}", response_model=AppOut)
def get_app(app_id: str, db: DbSession, _: AdminUser):
    jobs.reap(db)
    return _app_out(db, _get_app(db, app_id))


@router.patch("/applications/{app_id}", response_model=AppOut)
def update_app(
    app_id: str, body: AppUpdate, request: Request, db: DbSession, user: AdminUser
):
    app = _get_app(db, app_id)
    data = body.model_dump(exclude_unset=True)
    if "env" in data and data["env"] is not None:
        data["env"] = [e.model_dump() for e in body.env or []]
    try:
        app = service.update_settings(db, app, data)
    except service.AppError as error:
        _raise(error)
    actor, label = audit.user_actor(user)
    audit.record(
        db,
        action="app.update",
        result="success",
        actor=actor,
        actor_label=label,
        target_type="application",
        target_id=app.id,
        target_label=app.name,
        # Field names only: never values (they may be secrets).
        detail="changed " + ", ".join(sorted(data)) if data else None,
        request=request,
    )
    return _app_out(db, app)


@router.delete("/applications/{app_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_app(app_id: str, request: Request, db: DbSession, user: AdminUser):
    app = _get_app(db, app_id)
    actor, label = audit.user_actor(user)
    name = app.name
    service.remove_app(db, app, actor, label, request)
    audit.record(
        db,
        action="app.remove",
        result="success",
        actor=actor,
        actor_label=label,
        target_type="application",
        target_id=app_id,
        target_label=name,
        request=request,
    )


@router.post(
    "/applications/{app_id}/deployments",
    response_model=DeploymentOut,
    status_code=status.HTTP_202_ACCEPTED,
)
def create_deployment(
    app_id: str, body: DeployRequest, request: Request, db: DbSession, user: AdminUser
):
    """Queue a deployment. 202 means queued; follow the deployment for the outcome."""
    app = _get_app(db, app_id)
    actor, label = audit.user_actor(user)
    try:
        deployment = service.deploy(
            db, app, actor, label, ref=body.ref, request=request
        )
    except service.AppError as error:
        _raise(error)
    return _deployment_out(db, deployment, app)


@router.get("/applications/{app_id}/deployments", response_model=list[DeploymentOut])
def app_deployments(
    app_id: str,
    db: DbSession,
    _: AdminUser,
    limit: Annotated[int, Query(ge=1, le=100)] = 30,
):
    app = _get_app(db, app_id)
    return [
        _deployment_out(db, d, app) for d in service.list_deployments(db, app.id, limit)
    ]


@router.get("/deployments", response_model=list[DeploymentOut])
def all_deployments(
    db: DbSession,
    _: AdminUser,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    before: Annotated[str, Query(max_length=32)] | None = None,
    app_id: Annotated[str, Query(max_length=32)] | None = None,
):
    return [
        _deployment_out(db, d)
        for d in service.list_deployments(db, app_id, limit, before)
    ]


@router.get("/deployments/{deployment_id}", response_model=DeploymentDetail)
def get_deployment(deployment_id: str, db: DbSession, _: AdminUser):
    jobs.reap(db)
    deployment = service.get_deployment(db, deployment_id)
    if deployment is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Deployment not found")
    job = service.job_for(db, deployment)
    events = (
        [
            {"level": e.level, "message": e.message, "created_at": e.created_at}
            for e in jobs.events(db, job.id)
        ]
        if job
        else []
    )
    return DeploymentDetail(
        **_deployment_out(db, deployment).model_dump(),
        spec=deployment.spec or {},
        output=jobs.job_output(job) if job else None,
        events=events,
    )


@router.post(
    "/deployments/{deployment_id}/rollback",
    response_model=DeploymentOut,
    status_code=status.HTTP_202_ACCEPTED,
)
def rollback_deployment(
    deployment_id: str, request: Request, db: DbSession, user: AdminUser
):
    """Release this (earlier, successful) deployment's image again."""
    target = service.get_deployment(db, deployment_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Deployment not found")
    app = _get_app(db, target.application_id)
    actor, label = audit.user_actor(user)
    try:
        deployment = service.rollback(db, app, target, actor, label, request)
    except service.AppError as error:
        _raise(error)
    return _deployment_out(db, deployment, app)


@router.post(
    "/applications/{app_id}/logs",
    status_code=status.HTTP_202_ACCEPTED,
)
def request_logs(
    app_id: str, body: LogsRequest, request: Request, db: DbSession, user: ReaderUser
):
    """Ask the agent for the app's runtime output. Poll the returned job."""
    app = _get_app(db, app_id)
    actor, label = audit.user_actor(user)
    try:
        job = service.request_logs(
            db, app, actor, label, body.lines, body.since, request, body.worker
        )
    except service.AppError as error:
        _raise(error)
    return {"job_id": job.id}


@router.get("/applications/{app_id}/logs/{job_id}", response_model=LogsOut)
def read_logs(app_id: str, job_id: str, db: DbSession, _: AdminUser):
    jobs.reap(db)
    app = _get_app(db, app_id)
    try:
        return service.read_logs(db, app, job_id)
    except service.AppError as error:
        _raise(error)


@router.get("/applications/{app_id}/errors")
def app_errors(app_id: str, db: DbSession, _: AdminUser):
    """The app's errors grouped by cause, most recent first."""
    return service.error_groups(db, _get_app(db, app_id))


@router.post("/applications/{app_id}/errors/{group_id}/ignore")
def ignore_error(
    app_id: str,
    group_id: str,
    request: Request,
    db: DbSession,
    user: AdminUser,
    ignored: bool = True,
):
    """Stop (or start again) counting this error for alerts."""
    from app.apps.models import ErrorGroup

    app = _get_app(db, app_id)
    group = db.get(ErrorGroup, group_id)
    if group is None or group.application_id != app.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Error not found")
    group.ignored = ignored
    db.commit()
    actor, label = audit.user_actor(user)
    audit.record(
        db,
        action="app.error_ignore",
        result="success",
        actor=actor,
        actor_label=label,
        target_type="application",
        target_id=app.id,
        target_label=app.name,
        detail=f"{'ignored' if ignored else 'counted again'}: {group.fingerprint}",
        request=request,
    )
    return {"ignored": group.ignored}


@router.get("/applications/{app_id}/usage")
def app_usage(
    app_id: str,
    db: DbSession,
    _: AdminUser,
    range: Literal["1h", "24h", "7d"] = "24h",  # noqa: A002 - query name
):
    """The app's CPU and memory over time."""
    return service.usage_series(db, _get_app(db, app_id), range)


@router.get("/applications/{app_id}/requests")
def app_requests(
    app_id: str,
    db: DbSession,
    _: AdminUser,
    range: Annotated[str, Query(pattern="^(1h|24h|7d)$")] = "24h",  # noqa: A002
):
    """Traffic through the app's domains: requests, errors, p95 latency."""
    return service.request_series(db, _get_app(db, app_id), range)
