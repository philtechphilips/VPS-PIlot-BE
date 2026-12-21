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
- A Docker app's image, as VPSPilot built it there: the new server runs
  exactly what ran on the old one, without fetching or building anything.
- An app's code at the live commit, from the copy its deploys fetched
  there: what's built on the new server needs no access to the repository.

move.apps stops or starts apps, so nothing writes while their data is
copied.
"""

from __future__ import annotations

import gzip
import io
import json
import os
import re
import shutil
import subprocess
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
# What `docker save` writes that names the image (and so what `docker load`
# would tag): checked before anything is loaded.
IMAGE_NAMES = ("manifest.json", "index.json", "repositories")
MAX_IMAGE_NAMES = 1 << 20
# Marks the live commit while it's bundled on the old server, and keeps it
# from being cleaned away on the new one.
MOVE_REF = "refs/vpspilot/move"
MOVED_REF = "refs/vpspilot/moved"
GIT_TIMEOUT = 1800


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


def _image(args: dict[str, Any]) -> str:
    """Only an image VPSPilot built for the app (vpspilot/<app>:<tag>)."""
    app, runtime = _app(args)
    image = d._match(d.IMAGE_RE, args.get("image"), "image")
    tag = image.removeprefix(f"{d.IMAGE_PREFIX}/{app}:")
    if runtime != "docker" or tag == image or not re.fullmatch(r"[\w.-]{1,128}", tag):
        raise Rejected("invalid image")
    return image


def _pack_image(args: dict[str, Any], emit: Emit) -> dict[str, Any]:
    image = _image(args)
    path = transfers.pack_path(transfers._job_id(args))
    os.makedirs(transfers.OUT_DIR, mode=0o711, exist_ok=True)
    os.chmod(transfers.OUT_DIR, 0o711)
    try:
        if dbs._run(["docker", "image", "inspect", image], 15)[0] != 0:
            raise OSError(f"{image} isn't on this server any more")
        emit("step", f"Saving {image}")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with (
            os.fdopen(fd, "wb") as out,
            gzip.GzipFile(fileobj=out, mode="wb", compresslevel=1) as packed,
            subprocess.Popen(
                ["docker", "save", image],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as save,
        ):
            shutil.copyfileobj(save.stdout, packed, 1 << 20)
            error = save.stderr.read().decode(errors="replace")
            if save.wait() != 0:
                raise OSError(f"docker save failed: {dbs._clean_error(error)}")
    except OSError as error:
        if os.path.lexists(path):
            os.unlink(path)
        emit("error", str(error))
        return {"exit_code": 1, "output": "", "error": f"Packing failed: {error}"}
    _hand_to_agent(path)
    total = os.path.getsize(path)
    emit("info", f"{image} packed into {total} bytes")
    return {"exit_code": 0, "output": "", "result": {"path": path, "size": total}}


def _image_names(handle: Any, image: str) -> None:
    """Refuses an archive that would tag anything but this image."""
    repo, _, tag = image.rpartition(":")
    full = {image, f"docker.io/{image}", f"docker.io/library/{image}"}
    found = False
    with tarfile.open(fileobj=handle, mode="r|gz") as tar:
        for member in tar:
            name = member.name.removeprefix("./")
            if name not in IMAGE_NAMES:
                continue
            if not member.isreg() or member.size > MAX_IMAGE_NAMES:
                raise OSError(f"the image archive's {name} isn't usable")
            source = tar.extractfile(member)
            data = json.loads(source.read() if source else b"null")
            if name == "manifest.json":
                for entry in data if isinstance(data, list) else [None]:
                    tags = entry.get("RepoTags") if isinstance(entry, dict) else None
                    if not isinstance(tags, list) or not set(tags) <= full:
                        raise OSError("the image archive names other images")
                    found = found or bool(tags)
            elif name == "index.json":
                items = data.get("manifests") if isinstance(data, dict) else None
                for item in items if isinstance(items, list) else [None]:
                    notes = (
                        item.get("annotations") if isinstance(item, dict) else {}
                    ) or {}
                    if not isinstance(notes, dict):
                        raise OSError("the image archive names other images")
                    named = notes.get("io.containerd.image.name")
                    ref = notes.get("org.opencontainers.image.ref.name")
                    if (named is not None and named not in full) or (
                        ref is not None and ref not in (tag, image)
                    ):
                        raise OSError("the image archive names other images")
            elif not isinstance(data, dict) or any(
                key != repo or not isinstance(tags, dict) or set(tags) - {tag}
                for key, tags in data.items()
            ):
                raise OSError("the image archive names other images")
    if not found:
        raise OSError(f"the image archive doesn't hold {image}")


def _unpack_image(args: dict[str, Any], fd: int, emit: Emit) -> dict[str, Any]:
    try:
        image = _image(args)
        with os.fdopen(os.dup(fd), "rb") as handle:
            _image_names(handle, image)
        os.lseek(fd, 0, os.SEEK_SET)
        emit("step", f"Loading {image}")
        done = subprocess.run(
            ["docker", "load"], stdin=fd, capture_output=True, check=False
        )
        if done.returncode != 0:
            error = dbs._clean_error(done.stderr.decode(errors="replace"))
            raise OSError(f"docker load failed: {error}")
        if dbs._run(["docker", "image", "inspect", image], 15)[0] != 0:
            raise OSError(f"{image} wasn't loaded")
    except (OSError, ValueError, tarfile.TarError) as error:
        emit("error", str(error))
        return {"exit_code": 1, "output": "", "error": f"Unpacking failed: {error}"}
    finally:
        os.close(fd)
    emit("info", f"{image} is ready")
    return {"exit_code": 0, "output": "", "result": {"image_ref": image}}


def _code(args: dict[str, Any]) -> tuple[str, str, str]:
    """The app, its code's repository here and the commit."""
    app, _ = _app(args)
    commit = d._match(d.COMMIT_RE, args.get("commit"), "commit")
    return app, os.path.join(d.APPS_DIR, app, "src"), commit


def _git_in(src: str, *args: str, **extra: Any) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", src, "-c", "core.hooksPath=/dev/null", *args],
        env=d._git_env(),
        stdout=extra.pop("stdout", subprocess.PIPE),
        stderr=subprocess.PIPE,
        timeout=GIT_TIMEOUT,
        check=False,
        **extra,
    )


def _git_error(done: subprocess.CompletedProcess) -> str:
    lines = done.stderr.decode(errors="replace").strip().splitlines()
    return (lines or ["git failed"])[-1][:300]


def _pack_source(args: dict[str, Any], emit: Emit) -> dict[str, Any]:
    app, src, commit = _code(args)
    path = transfers.pack_path(transfers._job_id(args))
    os.makedirs(transfers.OUT_DIR, mode=0o711, exist_ok=True)
    os.chmod(transfers.OUT_DIR, 0o711)
    try:
        if not os.path.isdir(os.path.join(src, ".git")) or (
            _git_in(src, "cat-file", "-e", f"{commit}^{{commit}}").returncode != 0
        ):
            raise OSError(f"{commit[:12]} isn't in {app}'s code on this server")
        emit("step", f"Bundling {app}'s code at {commit[:12]}")
        marked = _git_in(src, "update-ref", MOVE_REF, commit)
        if marked.returncode != 0:
            raise OSError(_git_error(marked))
        try:
            fd = os.open(
                path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
            )
            with os.fdopen(fd, "wb") as out:
                done = _git_in(src, "bundle", "create", "-", MOVE_REF, stdout=out)
            if done.returncode != 0:
                raise OSError(_git_error(done))
        finally:
            _git_in(src, "update-ref", "-d", MOVE_REF)
    except (OSError, subprocess.TimeoutExpired) as error:
        if os.path.lexists(path):
            os.unlink(path)
        emit("error", str(error))
        return {"exit_code": 1, "output": "", "error": f"Packing failed: {error}"}
    _hand_to_agent(path)
    total = os.path.getsize(path)
    emit("info", f"{app}'s code packed into {total} bytes")
    return {"exit_code": 0, "output": "", "result": {"path": path, "size": total}}


def _unpack_source(args: dict[str, Any], fd: int, emit: Emit) -> dict[str, Any]:
    try:
        app, src, commit = _code(args)
        workdir = os.path.dirname(src)
        os.makedirs(workdir, mode=0o700, exist_ok=True)
        os.chmod(d.APPS_DIR, 0o700)
        if not os.path.isdir(os.path.join(src, ".git")):
            shutil.rmtree(src, ignore_errors=True)
            os.makedirs(src, mode=0o700)
            made = _git_in(src, "init", "-q")
            if made.returncode != 0:
                raise OSError(_git_error(made))
        # The download, as this process opened it (never a path it could swap).
        bundle = (
            f"/proc/self/fd/{fd}" if os.path.isdir("/proc/self/fd") else f"/dev/fd/{fd}"
        )
        os.lseek(fd, 0, os.SEEK_SET)
        heads = _git_in(src, "bundle", "list-heads", bundle, pass_fds=(fd,))
        if heads.returncode != 0 or heads.stdout.decode().split() != [
            commit,
            MOVE_REF,
        ]:
            raise OSError(f"the archive isn't {app}'s code at {commit[:12]}")
        emit("step", f"Unpacking {app}'s code at {commit[:12]}")
        os.lseek(fd, 0, os.SEEK_SET)
        done = _git_in(src, "bundle", "unbundle", bundle, pass_fds=(fd,))
        if done.returncode != 0:
            raise OSError(_git_error(done))
        # History starts at this commit, as after a shallow fetch.
        shallow = os.path.join(src, ".git", "shallow")
        if os.path.islink(shallow):
            raise OSError(f"{shallow} is a link")
        have = []
        if os.path.exists(shallow):
            with open(shallow) as handle:
                have = handle.read().split()
        if commit not in have:
            with open(shallow, "a") as handle:
                handle.write(f"{commit}\n")
        kept = _git_in(src, "update-ref", MOVED_REF, commit)
        if kept.returncode != 0 or (
            _git_in(src, "cat-file", "-e", f"{commit}^{{commit}}").returncode != 0
        ):
            raise OSError(f"{commit[:12]} didn't arrive")
    except (OSError, subprocess.TimeoutExpired) as error:
        emit("error", str(error))
        return {"exit_code": 1, "output": "", "error": f"Unpacking failed: {error}"}
    finally:
        os.close(fd)
    emit("info", f"{app}'s code at {commit[:12]} is here")
    return {"exit_code": 0, "output": "", "result": {"commit": commit}}


def _hand_to_agent(path: str) -> None:
    """Readable by the agent (which uploads it), like database exports."""
    ids = transfers._agent_ids()
    if ids:
        os.chown(path, 0, ids[1])
        os.chmod(path, 0o640)


def pack(args: dict[str, Any], emit: Emit) -> dict[str, Any]:
    kind = args.get("kind")
    if kind == "image":
        return _pack_image(args, emit)
    if kind == "source":
        return _pack_source(args, emit)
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
        extras = [] if users is None else [(USERS, users)]
    elif kind == "files":
        app, runtime = _app(args)
        roots = filebackups.sources(app, runtime)
        container = None
        extras = []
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
            for arc, data in extras:
                info = tarfile.TarInfo(arc)
                info.size, info.mode = len(data), 0o600
                tar.addfile(info, io.BytesIO(data))
                files, size = files + 1, size + len(data)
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
    if kind == "image":
        return _unpack_image(args, fd, emit)
    if kind == "source":
        return _unpack_source(args, fd, emit)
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
    except (
        OSError,
        ValueError,
        subprocess.TimeoutExpired,
        tarfile.TarError,
        filebackups.b.Failed,
    ) as error:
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
