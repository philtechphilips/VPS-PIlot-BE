"""Moving everything a server runs to another one (see servers.moving)."""

from datetime import datetime
from typing import Annotated, Any, NoReturn

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, StringConstraints

from app.audit import service as audit
from app.auth.dependencies import AdminUser
from app.core.database import DbSession
from app.servers import moving
from app.servers.models import Server, ServerMove

router = APIRouter(prefix="/api/v1/servers", tags=["Servers"])


class MoveIn(BaseModel):
    target_server_id: Annotated[str, StringConstraints(max_length=32)]
    # Where the old server forwards visitors; worked out when left out.
    forward_to: Annotated[str, StringConstraints(max_length=45)] | None = None


class MoveOut(BaseModel):
    id: str
    status: str
    step: str
    source_server: dict[str, Any] | None
    target_server: dict[str, Any] | None
    forward_to: str | None
    apps: list[dict[str, Any]]
    databases: list[dict[str, Any]]
    domains: list[dict[str, Any]]
    certificates_missing: list[str]
    last_forwarded: str | None
    error: str | None
    # The app that failed: its last output, and its deployment's full log.
    failure: dict[str, Any] | None
    created_at: datetime
    switched_at: datetime | None
    finished_at: datetime | None


def _raise(error: moving.MoveError) -> NoReturn:
    raise HTTPException(status_code=error.status_code, detail=error.detail)


def _server(db, server_id: str) -> Server:
    server = db.get(Server, server_id)
    if server is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Server not found")
    return server


def _brief(server: Server | None) -> dict[str, Any] | None:
    if server is None:
        return None
    return {
        "id": server.id,
        "name": server.name,
        "address": moving.forward_address(server),
    }


def _app_stage(move: ServerMove, entry: dict[str, Any]) -> str:
    if move.status in ("done", "forwarding"):
        return "done" if entry.get("moved") else "stayed"
    if entry.get("files_done") or (entry["stage"] == "done" and not entry["files"]):
        return "done"
    if entry.get("pack"):
        return "files"
    if entry.get("deployment"):
        return "releasing"
    if entry.get("image"):
        return "built"
    if entry.get("build"):
        return "building"
    return "waiting"


def _out(db, move: ServerMove) -> MoveOut:
    state = move.state or {}
    dns = state.get("dns") or {}
    return MoveOut(
        id=move.id,
        status=move.status,
        step=move.step,
        source_server=_brief(db.get(Server, move.source_server_id)),
        target_server=_brief(db.get(Server, move.target_server_id)),
        forward_to=state.get("forward_to"),
        apps=[
            {
                "id": e["id"],
                "name": e["name"],
                "runtime": e["runtime"],
                "port": e["port"],
                "old_port": e["old_port"],
                "stage": _app_stage(move, e),
            }
            for e in state.get("apps", [])
        ],
        databases=[
            {
                "id": e["id"],
                "name": e["name"],
                "engine": e["engine"],
                "stage": e["stage"],
            }
            for e in state.get("databases", [])
        ],
        domains=[
            {"host": d["host"], "dns": dns.get(d["host"])}
            for d in state.get("domains", [])
        ],
        certificates_missing=state.get("certs_missing") or [],
        last_forwarded=state.get("last_forwarded"),
        error=move.error,
        failure=state.get("failure") if move.status == "failed" else None,
        created_at=move.created_at,
        switched_at=move.switched_at,
        finished_at=move.finished_at,
    )


def _audit(db, user, request, action: str, server: Server, detail: str) -> None:
    actor, label = audit.user_actor(user)
    audit.record(
        db,
        action=action,
        result="success",
        actor=actor,
        actor_label=label,
        target_type="server",
        target_id=server.id,
        target_label=server.name,
        detail=detail,
        request=request,
    )


def _active(db, server: Server) -> ServerMove:
    move = moving.active_for(db, server.id)
    if move is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No move in progress")
    return move


@router.get("/{server_id}/move")
def move_status(server_id: str, db: DbSession, _: AdminUser):
    """What moving the server would take along, and its latest move."""
    server = _server(db, server_id)
    latest = moving.latest_for(db, server.id)
    return {
        "plan": moving.plan(db, server),
        "move": _out(db, latest) if latest else None,
    }


@router.post("/{server_id}/move", status_code=202)
def start_move(
    server_id: str, body: MoveIn, request: Request, db: DbSession, user: AdminUser
):
    server = _server(db, server_id)
    target = _server(db, body.target_server_id)
    actor, label = audit.user_actor(user)
    try:
        move = moving.start(db, server, target, actor, label, body.forward_to)
    except moving.MoveError as error:
        _raise(error)
    _audit(db, user, request, "server.move", server, f"to {target.name}")
    return _out(db, move)


@router.post("/{server_id}/move/finish")
def finish_move(server_id: str, request: Request, db: DbSession, user: AdminUser):
    server = _server(db, server_id)
    move = _active(db, server)
    actor, label = audit.user_actor(user)
    try:
        move = moving.finish(db, move, actor, label)
    except moving.MoveError as error:
        _raise(error)
    _audit(db, user, request, "server.move_finish", server, "old copies removed")
    return _out(db, move)


@router.post("/{server_id}/move/cancel")
def cancel_move(server_id: str, request: Request, db: DbSession, user: AdminUser):
    server = _server(db, server_id)
    move = _active(db, server)
    try:
        move = moving.cancel(db, move)
    except moving.MoveError as error:
        _raise(error)
    _audit(db, user, request, "server.move_cancel", server, "nothing changed")
    return _out(db, move)
