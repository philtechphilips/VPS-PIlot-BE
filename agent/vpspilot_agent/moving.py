"""Moving a whole server (run by the privileged helper).

The control plane moves everything a server runs to another one. The data
travels as plain tar.gz archives through the control plane, like database
exports: the old server packs (move.pack, uploaded by the agent), the new
server unpacks what its agent downloaded (move.unpack).

- A managed database is copied whole: its container is stopped for a
  consistent copy, its volume packed, and the container started again. On
  the new server the volume is filled first, so the database container
  starts on exactly the same data, users and passwords.
- An app's files are what its backups hold (see filebackups.sources).

move.apps stops or starts apps, so nothing writes while their data is
copied.
"""

from __future__ import annotations

import io
import os
import tarfile
from typing import Any

from vpspilot_agent import databases as dbs
from vpspilot_agent import deploy as d
from vpspilot_agent import filebackups, transfers
from vpspilot_agent.errors import Rejected

Emit = dbs.Emit
STOP_TIMEOUT = 60
# The archive's top folder for a database volume.
DATA = "data"
# A Redis database's ACL users (from its config file, outside the volume).
USERS = "users.acl"
# Where unpack leaves them for db.create, which adds them to the new config.
MOVED_USERS = "moved-users"


def _app(item: Any) -> tuple[str, str]:
    if not isinstance(item, dict):
        raise Rejected("invalid app")
    app = d._match(d.APP_RE, item.get("app"), "app name")
    runtime = item.get("runtime", "docker")
    if runtime not in d.RUNTIMES:
        raise Rejected("invalid runtime")
    return app, runtime


def _database(args: dict[str, Any]) -> tuple[str, str]:
    name = dbs._match(dbs.NAME_RE, args.get("name"), "database name")
    return name, dbs.PREFIX + name


def _redis_users(name: str) -> bytes | None:
    """A managed Redis database's ACL users, as kept in its config file
    (passwords hashed)."""
    conf = os.path.join(dbs.DATA_DIR, name, "redis.conf")
    if not os.path.isfile(conf):
        return None
    with open(conf) as handle:
        lines = [
            line for line in handle.read().splitlines() if line.startswith("user ")
        ]
    return "".join(f"{line}\n" for line in lines).encode()


def _save_users(name: str, data: bytes) -> None:
    """Left for db.create, which adds them to the new config file."""
    lines = [
        line
        for line in data.decode("utf-8", "replace").splitlines()
        if line.startswith("user ") and "\r" not in line
    ]
    folder = os.path.join(dbs.DATA_DIR, name)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, MOVED_USERS)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write("".join(f"{line}\n" for line in lines))


def _hand_to_agent(path: str) -> None:
    """Readable by the agent (which uploads it), like database exports."""
    ids = transfers._agent_ids()
    if ids:
        os.chown(path, 0, ids[1])
        os.chmod(path, 0o640)


def pack(args: dict[str, Any], emit: Emit) -> dict[str, Any]:
    kind = args.get("kind")
    job_id = transfers._job_id(args)
    if kind == "database":
        name, container = _database(args)
        found = filebackups._mountpoint(container)
        if found is None:
            return {
                "exit_code": 1,
                "output": "",
                "error": f"{container} has no data volume on this server",
            }
        roots = [(DATA, found)]
        users = _redis_users(name)
    elif kind == "files":
        app, runtime = _app(args)
        roots = filebackups.sources(app, runtime)
        container = None
        users = None
    else:
        raise Rejected("invalid kind")
    os.makedirs(transfers.OUT_DIR, mode=0o711, exist_ok=True)
    os.chmod(transfers.OUT_DIR, 0o711)
    path = transfers.pack_path(job_id)
    files = size = skipped = 0
    stopped = False
    try:
        if container:
            # A database's files are only consistent while it's stopped.
            emit("step", f"Stopping {container} for a consistent copy")
            code, _, err = dbs._run(
                ["docker", "stop", "-t", str(STOP_TIMEOUT), container],
                STOP_TIMEOUT + 30,
            )
            if code != 0:
                raise OSError(f"couldn't stop {container}: {dbs._clean_error(err)}")
            stopped = True
        emit("step", "Packing " + (", ".join(arc for arc, _ in roots) or "nothing"))
        # A fresh file in a root-owned folder: nothing to follow or replace.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as out, tarfile.open(fileobj=out, mode="w|gz") as tar:
            for arc, root in roots:
                f, s, k = filebackups._add_tree(tar, root, arc)
                files, size, skipped = files + f, size + s, skipped + k
            if container and skipped:
                # A database copy missing files isn't a copy.
                raise OSError(f"{skipped} of {container}'s files couldn't be read")
            if users is not None:
                info = tarfile.TarInfo(USERS)
                info.size, info.mode = len(users), 0o600
                tar.addfile(info, io.BytesIO(users))
    except (OSError, tarfile.TarError) as error:
        if os.path.lexists(path):
            os.unlink(path)
        emit("error", str(error))
        return {"exit_code": 1, "output": "", "error": f"Packing failed: {error}"}
    finally:
        if stopped and args.get("restart", True) is not False:
            emit("step", f"Starting {container} again")
            dbs._run(["docker", "start", container], 120)
    if skipped:
        emit("warn", f"{skipped} files couldn't be read and were skipped")
    _hand_to_agent(path)
    total = os.path.getsize(path)
    emit("info", f"{files} files ({size} bytes) packed into {total} bytes")
    return {
        "exit_code": 0,
        "output": "",
        "result": {"path": path, "size": total, "files": files, "bytes": size},
    }


def _fill_volume(tar: tarfile.TarFile, root: str, name: str) -> tuple[int, int]:
    """Unpack a database archive into an empty volume, keeping the numeric
    owners (the database runs as its image's user, not one of this host's)."""
    files = size = 0
    kwargs = {"filter": "tar"} if hasattr(tarfile, "tar_filter") else {}
    for member in tar:
        if member.name == USERS and member.isreg() and member.size <= 1 << 20:
            source = tar.extractfile(member)
            _save_users(name, source.read() if source else b"")
            continue
        if member.name != DATA and not member.name.startswith(DATA + "/"):
            raise OSError(f"unexpected entry {member.name}")
        rel = member.name[len(DATA) + 1 :]
        if not rel:
            # The volume's own folder: its owner and mode matter (PostgreSQL
            # refuses a data folder others can read).
            os.chown(root, member.uid, member.gid)
            os.chmod(root, member.mode & 0o7777)
            continue
        if member.isdev() or member.isfifo():
            continue
        if not filebackups._inside(root, rel):
            raise OSError(f"unsafe path {member.name}")
        member.name = rel
        if member.islnk():
            link = member.linkname[len(DATA) + 1 :]
            if not member.linkname.startswith(DATA + "/") or not filebackups._inside(
                root, link
            ):
                continue
            member.linkname = link
        if member.isreg():
            files += 1
            size += member.size
        tar.extract(member, root, numeric_owner=True, **kwargs)
    return files, size


def unpack(args: dict[str, Any], emit: Emit) -> dict[str, Any]:
    kind = args.get("kind")
    fd = transfers._open_upload(args.get("path"))
    state = {"stopped": False}
    app = runtime = None
    try:
        with (
            os.fdopen(fd, "rb") as handle,
            tarfile.open(fileobj=handle, mode="r|gz") as tar,
        ):
            if kind == "database":
                name, volume = _database(args)
                if dbs._run(["docker", "container", "inspect", volume], 15)[0] == 0:
                    raise OSError(f"a container named {volume} already exists here")
                if dbs._run(["docker", "volume", "inspect", volume], 15)[0] == 0:
                    raise OSError(
                        f"a volume named {volume} already exists here (data kept from "
                        f"an earlier database?). Remove it with `docker volume rm "
                        f"{volume}` if you don't need it, then try again"
                    )
                dbs._run(["docker", "volume", "create", volume], 30)
                root = filebackups._mountpoint(volume)
                if root is None:
                    raise OSError(f"couldn't create the volume {volume}")
                emit("step", f"Copying {name}'s data into {volume}")
                try:
                    files, size = _fill_volume(tar, root, name)
                except (OSError, tarfile.TarError):
                    dbs._run(["docker", "volume", "rm", "-f", volume], 60)
                    raise
            elif kind == "files":
                app, runtime = _app(args)
                targets = filebackups.restore_targets(app, runtime)
                files, size, missing = filebackups.put_back(
                    tar, app, runtime, "replace", targets, emit, state
                )
                for arc in sorted(missing):
                    emit("warn", f"{arc} doesn't exist on this server; skipped")
            else:
                raise Rejected("invalid kind")
    except (OSError, tarfile.TarError, filebackups.b.Failed) as error:
        emit("error", str(error))
        return {"exit_code": 1, "output": "", "error": f"Unpacking failed: {error}"}
    finally:
        if state["stopped"] and app and runtime:
            emit("step", "Starting the app")
            filebackups._control(app, runtime, "start")
    emit("info", f"Unpacked {files} files ({size} bytes)")
    return {
        "exit_code": 0,
        "output": "",
        "result": {"files": files, "bytes": size},
    }


def apps(args: dict[str, Any]) -> dict[str, Any]:
    """Stop or start apps (and their workers)."""
    action = args.get("action")
    if action not in ("stop", "start"):
        raise Rejected("invalid action")
    items = args.get("apps")
    if not isinstance(items, list) or not 1 <= len(items) <= 500:
        raise Rejected("invalid apps")
    for app, runtime in [_app(item) for item in items]:
        filebackups._control(app, runtime, action)
    return {"exit_code": 0, "output": ""}


OPERATIONS = {"move.apps": apps}
STREAMING = {"move.pack": pack, "move.unpack": unpack}
