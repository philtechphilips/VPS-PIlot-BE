"""Deployments, run by the privileged helper (root).

Three runtimes share this entry point: Docker (below), native systemd
releases (native.py) and Docker Compose projects (compose.py).

One deployment: fetch the source (shallow Git checkout or image pull), build
an image tagged with the commit, start it as a *candidate* on a loopback
port, health-check it, and only then replace the live container. If the new
container fails after the swap, the previous one is put back.

Every input is validated again here, even though the control plane already
did: this module is the last line before root runs anything. Commands are
argument lists; nothing goes through a shell.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from vpspilot_agent import buildpacks
from vpspilot_agent.errors import Rejected

APPS_DIR = "/var/lib/vpspilot-apps"
NETWORK = "vpspilot"
IMAGE_PREFIX = "vpspilot"
KEEP_IMAGES = 5

APP_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$")
HEX_RE = re.compile(r"^[0-9a-f]{32}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
GIT_URL_RE = re.compile(r"^https://[A-Za-z0-9.-]+(:[0-9]+)?/[A-Za-z0-9._~/-]+$")
REF_RE = re.compile(r"^[A-Za-z0-9._/][A-Za-z0-9._/-]{0,199}$")
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/:@-]{0,299}$")
PATH_RE = re.compile(r"^[A-Za-z0-9._-][A-Za-z0-9._/-]{0,199}$")
SERVICE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$")
WORKER_RE = re.compile(r"^[a-z][a-z0-9-]{0,29}$")
RUNTIMES = ("docker", "systemd", "compose")
HEALTH_RE = re.compile(r"^/[A-Za-z0-9._~/?=&%-]{0,199}$")
CPUS_RE = re.compile(r"^\d{1,2}(\.\d{1,2})?$")
# Where a Docker app keeps files between deploys (its vp-<app>-data volume).
DATA_PATH_RE = re.compile(r"^/[A-Za-z0-9._-][A-Za-z0-9._/-]{0,198}$")
MEMORY_RE = re.compile(r"^\d{1,6}[kmg]$")
ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
MAX_COMMAND = 500
MAX_WORKERS = 10
# A worker finishing its current job (Laravel's queue:work stops on SIGTERM).
WORKER_STOP_SECONDS = 30
# GitHub tokens are long (hundreds of chars) and may contain "." and "-".
# The token reaches git base64-encoded via environment config, never a shell.
GIT_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]{20,2048}$")

GIT_TIMEOUT = 300
BUILD_TIMEOUT = 20 * 60
PULL_TIMEOUT = 10 * 60
DOCKER_TIMEOUT = 60
MAX_LINE = 1000
TAIL_LINES = 400

Emit = Callable[[str, str], None]


class Failed(Exception):
    pass


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _match(regex: re.Pattern[str], value: Any, what: str) -> str:
    if not isinstance(value, str) or not regex.fullmatch(value):
        raise Rejected(f"invalid {what}")
    if ".." in value and regex in (REF_RE, PATH_RE):
        raise Rejected(f"invalid {what}")
    return value


def _port(value: Any, low: int, what: str) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not low <= value <= 65535
    ):
        raise Rejected(f"invalid {what}")
    return value


def validate(args: dict[str, Any]) -> dict[str, Any]:
    source = args.get("source")
    if not isinstance(source, dict):
        raise Rejected("invalid source")
    if source.get("type") == "git":
        clean_source = {
            "type": "git",
            "url": _match(GIT_URL_RE, source.get("url"), "repository URL"),
            "ref": _match(REF_RE, source.get("ref"), "ref"),
        }
    elif source.get("type") == "image":
        clean_source = {
            "type": "image",
            "image": _match(IMAGE_RE, source.get("image"), "image"),
            "pull": bool(source.get("pull", True)),
        }
    elif source.get("type") == "release":
        # Rollback of a native or Compose app: a release kept on the server.
        clean_source = {
            "type": "release",
            "release": _match(HEX_RE, source.get("release"), "release"),
        }
    else:
        raise Rejected("invalid source")
    runtime = args.get("runtime", "docker")
    if runtime not in RUNTIMES:
        raise Rejected("invalid runtime")
    allowed = {"docker": ("git", "image"), "systemd": ("git", "release")}
    if clean_source["type"] not in allowed.get(runtime, ("git", "release")):
        raise Rejected(f"invalid source for the {runtime} runtime")
    compose_file = args.get("compose_file")
    compose_service = args.get("compose_service")
    env = args.get("env") or {}
    if not isinstance(env, dict) or len(env) > 101:
        raise Rejected("invalid env")
    for key, value in env.items():
        _match(ENV_KEY_RE, key, "variable name")
        if (
            not isinstance(value, str)
            or "\n" in value
            or "\r" in value
            or len(value) > 8192
        ):
            raise Rejected(f"invalid value for {key}")
    timeout = args.get("health_timeout", 60)
    if not isinstance(timeout, int) or not 5 <= timeout <= 600:
        raise Rejected("invalid health timeout")
    commands = {}
    for name in ("build_command", "start_command", "release_command"):
        value = args.get(name)
        if value is not None and (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > MAX_COMMAND
            or "\n" in value
            or "\r" in value
        ):
            raise Rejected(f"invalid {name.replace('_', ' ')}")
        commands[name] = value.strip() if value else None
    git_token = args.get("git_token")
    if git_token is not None and (
        clean_source["type"] != "git"
        or not isinstance(git_token, str)
        or not GIT_TOKEN_RE.fullmatch(git_token)
    ):
        raise Rejected("invalid git token")
    secret_keys = args.get("secret_keys") or []
    if not isinstance(secret_keys, list) or not all(k in env for k in secret_keys):
        raise Rejected("invalid secret keys")
    cpus, memory = args.get("cpus"), args.get("memory")
    workers = args.get("workers") or []
    if not isinstance(workers, list) or len(workers) > MAX_WORKERS:
        raise Rejected("invalid workers")
    clean_workers: list[dict[str, str]] = []
    for worker in workers:
        if not isinstance(worker, dict):
            raise Rejected("invalid worker")
        name = _match(WORKER_RE, worker.get("name"), "worker name")
        command = worker.get("command")
        if (
            not isinstance(command, str)
            or not command.strip()
            or len(command) > MAX_COMMAND
            or "\n" in command
            or "\r" in command
        ):
            raise Rejected(f"invalid command for worker {name}")
        if any(w["name"] == name for w in clean_workers):
            raise Rejected(f"worker {name} is listed twice")
        clean_workers.append({"name": name, "command": command.strip()})
    if clean_workers and runtime != "docker":
        raise Rejected("workers need the docker runtime")
    # Build (or pull) the image now and release it later: a server move
    # builds every app on the new server before the switch.
    build_only = args.get("build_only") is True
    if build_only and runtime != "docker":
        raise Rejected("only Docker apps can be built ahead")
    data_path = args.get("data_path")
    if data_path is not None and (
        not isinstance(data_path, str)
        or not DATA_PATH_RE.fullmatch(data_path)
        or ".." in data_path.split("/")
    ):
        raise Rejected("invalid data folder")
    return {
        "runtime": runtime,
        "compose_file": _match(PATH_RE, compose_file, "compose file")
        if compose_file is not None
        else None,
        "compose_service": _match(SERVICE_RE, compose_service, "compose service")
        if compose_service is not None
        else None,
        "app": _match(APP_RE, args.get("app"), "app name"),
        "deployment_id": _match(HEX_RE, args.get("deployment_id"), "deployment id"),
        "source": clean_source,
        "dockerfile": _match(
            PATH_RE, args.get("dockerfile", "Dockerfile"), "Dockerfile path"
        ),
        "context": _match(PATH_RE, args.get("context", "."), "build context"),
        "container_port": _port(args.get("container_port"), 1, "container port"),
        "host_port": _port(args.get("host_port"), 1024, "host port"),
        "health_path": _match(HEALTH_RE, args.get("health_path", "/"), "health path"),
        "health_timeout": timeout,
        "cpus": _match(CPUS_RE, cpus, "CPU limit") if cpus is not None else None,
        "memory": _match(MEMORY_RE, memory, "memory limit")
        if memory is not None
        else None,
        "data_path": data_path,
        # Bind the host port to 127.0.0.1: reachable only through the
        # app's domains (Docker-published ports skip the firewall).
        "private_port": args.get("private_port") is True,
        "env": dict(env),
        "secret_keys": list(secret_keys),
        "workers": clean_workers,
        **commands,
        "git_token": git_token,
        "build_only": build_only,
    }


# ---------------------------------------------------------------------------
# Process helpers
# ---------------------------------------------------------------------------


class Redactor:
    """Masks env values so they never reach logs or the control plane."""

    def __init__(self, values: list[str]):
        self.values = sorted({v for v in values if len(v) >= 4}, key=len, reverse=True)

    def __call__(self, text: str) -> str:
        for value in self.values:
            text = text.replace(value, "••••••")
        return text


def _stream(
    cmd: list[str],
    emit: Emit,
    timeout: int,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int, list[str]]:
    """Run a command, forwarding each output line. Returns (exit code, tail)."""
    tail: list[str] = []
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
        )
    except OSError as error:
        emit("error", str(error))
        return 127, [str(error)]
    timer = threading.Timer(timeout, proc.kill)
    timer.start()
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            line = line.rstrip("\n")[:MAX_LINE]
            tail.append(line)
            del tail[:-TAIL_LINES]
            emit("output", line)
        code = proc.wait()
    finally:
        timer.cancel()
    if code < 0:
        emit("error", f"Timed out after {timeout}s")
        return 124, tail
    return code, tail


def _run(
    cmd: list[str], timeout: int = DOCKER_TIMEOUT, cwd: str | None = None, env=None
) -> tuple[int, str]:
    try:
        done = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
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
    return done.returncode, ((done.stdout or "") + (done.stderr or "")).strip()


def _docker_config_dir() -> str:
    # The helper runs with ProtectHome, so /root is read-only and the docker
    # CLI (buildx in particular) can't create ~/.docker there.
    path = os.path.join(APPS_DIR, ".docker")
    try:
        os.makedirs(path, mode=0o700, exist_ok=True)
    except OSError:
        pass
    return path


def _git_env() -> dict[str, str]:
    return {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
        "DOCKER_CONFIG": _docker_config_dir(),
        # Never wait for credentials: private repos fail fast instead.
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/bin/false",
        "GIT_CONFIG_NOSYSTEM": "1",
    }


def _inside(base: str, rel: str) -> str:
    """Resolve rel under base, refusing anything (incl. symlinks) that escapes."""
    base_real = os.path.realpath(base)
    path = os.path.realpath(os.path.join(base_real, rel))
    if path != base_real and not path.startswith(base_real + os.sep):
        raise Failed(f"{rel} points outside the repository")
    return path


# ---------------------------------------------------------------------------
# Docker helpers
# ---------------------------------------------------------------------------


def _container_exists(name: str) -> bool:
    return _run(["docker", "container", "inspect", name], timeout=15)[0] == 0


def _running(name: str) -> bool:
    code, out = _run(
        ["docker", "inspect", "-f", "{{.State.Running}}", name], timeout=15
    )
    return code == 0 and out.strip() == "true"


def _remove(name: str) -> None:
    _run(["docker", "rm", "-f", name], timeout=DOCKER_TIMEOUT)


def _run_args(
    spec: dict[str, Any], name: str, image: str, env_file: str, publish: str
) -> list[str]:
    cmd = [
        "docker",
        "run",
        "-d",
        "--name",
        name,
        # Private network shared with managed databases (vpdb-<name>).
        "--network",
        NETWORK,
        "--env-file",
        env_file,
        "-p",
        publish,
        "--label",
        f"vpspilot.app={spec['app']}",
        "--label",
        f"vpspilot.deployment={spec['deployment_id']}",
        "--log-opt",
        "max-size=10m",
        "--log-opt",
        "max-file=3",
    ]
    # Shared by the candidate and the live container, kept across deploys.
    cmd += _data_mount(spec)
    if spec["cpus"]:
        cmd += ["--cpus", spec["cpus"]]
    if spec["memory"]:
        cmd += ["--memory", spec["memory"]]
    return [*cmd, image]


def _docker_error(out: str) -> str:
    """The useful sentence from a `docker run` failure."""
    lines = [
        line.strip()
        for line in out.splitlines()
        if line.strip() and not line.startswith("Run 'docker")
    ]
    message = lines[-1] if lines else "docker run failed"
    message = re.sub(r"^docker: Error response from daemon:\s*", "", message)
    port = re.search(r"Bind for [^ ]*:(\d+) failed: port is already allocated", message)
    if port:
        return (
            f"Port {port.group(1)} is already in use on this server. "
            "Pick another public port in the app's settings."
        )
    return message[:400]


def _check_port(port: int, ours: set[str], emit: Emit) -> None:
    """Fail before building if something else holds the app's public port."""
    code, out = _run(
        ["docker", "ps", "--filter", f"publish={port}", "--format", "{{.Names}}"],
        timeout=15,
    )
    holders = [n for n in out.split() if n not in ours] if code == 0 else []
    if holders:
        raise Failed(
            f"Port {port} is already used by the container {holders[0]}. "
            "Pick another public port in the app's settings, or stop that container."
        )
    if code == 0 and any(n in ours for n in out.split()):
        return  # our current release holds it; the swap frees it
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("0.0.0.0", port))
    except OSError:
        raise Failed(
            f"Port {port} is already in use on this server by another program. "
            "Pick another public port in the app's settings."
        ) from None
    finally:
        probe.close()
    emit("info", f"Port {port} is free")


def _loopback_port(name: str, container_port: int) -> int | None:
    code, out = _run(["docker", "port", name, f"{container_port}/tcp"], timeout=15)
    if code != 0:
        return None
    for line in out.splitlines():
        host, _, port = line.strip().rpartition(":")
        if host in ("127.0.0.1", "0.0.0.0") and port.isdigit():
            return int(port)
    return None


def _healthy(
    name: str,
    port: int,
    path: str,
    timeout: int,
    emit: Emit,
    alive: Callable[[], bool] | None = None,
    what: str = "The container",
) -> bool:
    url = f"http://127.0.0.1:{port}{path}"
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        if not (alive() if alive else _running(name)):
            emit("error", f"{what} exited")
            return False
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                if response.status < 400:
                    emit(
                        "info",
                        f"Health check passed: {path} returned {response.status}",
                    )
                    return True
                last = f"HTTP {response.status}"
        except urllib.error.HTTPError as error:
            last = f"HTTP {error.code}"
            if error.code < 400:
                return True
        except (urllib.error.URLError, OSError) as error:
            last = str(getattr(error, "reason", error))
        time.sleep(2)
    emit("error", f"Health check failed after {timeout}s ({last or 'no response'})")
    if last.startswith("HTTP 4"):
        # It's running and answering, just not on that path.
        emit(
            "warn",
            f"The app is up but answers {last} on {path}. Set the health check path "
            "in the app's settings to a route that returns 200, such as /health.",
        )
    return False


def _container_logs(name: str, emit: Emit, redact: Redactor) -> None:
    code, out = _run(["docker", "logs", "--tail", "40", name], timeout=15)
    if code == 0 and out:
        emit("warn", "Container logs:")
        for line in out.splitlines()[-40:]:
            emit("output", redact(line[:MAX_LINE]))


def _prune_images(app: str, keep_ref: str) -> None:
    code, out = _run(
        [
            "docker",
            "image",
            "ls",
            f"{IMAGE_PREFIX}/{app}",
            "--format",
            "{{.Repository}}:{{.Tag}}",
        ],
        timeout=30,
    )
    if code != 0:
        return
    # `docker image ls` lists newest first.
    refs = [r for r in out.splitlines() if r and not r.endswith(":<none>")]
    for ref in refs[KEEP_IMAGES:]:
        if ref != keep_ref:
            _run(["docker", "image", "rm", ref], timeout=60)


# ---------------------------------------------------------------------------
# Operations
# ---------------------------------------------------------------------------


def _fetch(spec: dict[str, Any], workdir: str, emit: Emit) -> tuple[str, str]:
    source = spec["source"]
    src = os.path.join(workdir, "src")
    env = _git_env()
    if spec["git_token"]:
        # Private repo: pass the short-lived token as an HTTP header through
        # git's environment config, so it is never written to .git/config,
        # the remote URL, or the process list (root-only /proc/<pid>/environ).
        basic = base64.b64encode(
            f"x-access-token:{spec['git_token']}".encode()
        ).decode()
        host = re.match(r"^https://[^/]+/", source["url"])
        scope = host.group(0) if host else source["url"]
        env.update(
            {
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": f"http.{scope}.extraheader",
                "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}",
            }
        )
    if not os.path.isdir(os.path.join(src, ".git")):
        shutil.rmtree(src, ignore_errors=True)
        os.makedirs(src, mode=0o700)
        _run(["git", "init", "-q", src], env=env)
    git = [
        "git",
        "-C",
        src,
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
    ]
    _run([*git, "remote", "remove", "origin"], env=env)
    _run([*git, "remote", "add", "origin", source["url"]], env=env)
    checkout = "FETCH_HEAD"
    if COMMIT_RE.fullmatch(source["ref"]) and (
        _run([*git, "cat-file", "-e", f"{source['ref']}^{{commit}}"], env=env)[0] == 0
    ):
        # An exact commit that's already here (a server move brought it along):
        # the same code, without asking the repository again.
        emit("step", f"{source['ref'][:12]} is already on this server")
        checkout = source["ref"]
    else:
        emit("step", f"Fetching {source['ref']} from {source['url']}")
        code, tail = _stream(
            [*git, "fetch", "--depth", "1", "--no-tags", "origin", source["ref"]],
            emit,
            GIT_TIMEOUT,
            env=env,
        )
        if code != 0:
            last = (tail or ["git failed"])[-1]
            raise Failed(f"Couldn't fetch {source['ref']}: {last}")
    for cmd in (["checkout", "-q", "--force", checkout], ["clean", "-q", "-ffdx"]):
        code, out = _run([*git, *cmd], env=env)
        if code != 0:
            raise Failed(out or "git checkout failed")
    code, out = _run([*git, "log", "-1", "--format=%H%n%s"], env=env)
    if code != 0:
        raise Failed("Couldn't read the commit")
    sha, _, message = out.partition("\n")
    emit("info", f"Checked out {sha[:12]} {message[:120]}")
    from vpspilot_agent import audit  # audit imports this module

    audit.warn_secrets(src, emit)
    return sha.strip(), message.strip()


def _builder_env() -> dict[str, str]:
    # Distro docker packages often ship without buildx; fall back to the
    # classic builder rather than failing.
    if _run(["docker", "buildx", "version"], timeout=15)[0] == 0:
        return {"DOCKER_BUILDKIT": "1", "BUILDKIT_PROGRESS": "plain"}
    return {"DOCKER_BUILDKIT": "0"}


PULL_ERRORS = (
    "toomanyrequests",  # registry rate limit
    "pull access denied",  # a base image that only exists locally
    "failed to resolve source metadata",  # BuildKit couldn't reach the registry
    "error response from daemon: get",  # the classic builder couldn't
)


def _pull_refused(tail: list[str]) -> bool:
    text = "\n".join(tail).lower()
    return any(e in text for e in PULL_ERRORS)


def _build(spec: dict[str, Any], workdir: str, sha: str, emit: Emit) -> tuple[str, str]:
    """Build the image; returns (image, how it was built)."""
    src = os.path.join(workdir, "src")
    context = _inside(src, spec["context"])
    dockerfile = _inside(src, spec["dockerfile"])
    # Non-secret variables are passed as build args (by name only, so the
    # values stay out of the process list); secrets are runtime-only.
    build_args = [
        k for k in spec["env"] if k not in spec["secret_keys"] and k != "PORT"
    ]
    if os.path.isfile(dockerfile):
        method = f"Dockerfile ({spec['dockerfile']})"
        if spec["build_command"] or spec["start_command"]:
            emit("warn", "Build/start commands are ignored when a Dockerfile is used")
    elif spec["dockerfile"] != "Dockerfile":
        raise Failed(f"No {spec['dockerfile']} in the repository")
    else:
        try:
            plan = buildpacks.plan(
                context, spec["build_command"], spec["start_command"], build_args
            )
        except buildpacks.Unsupported as error:
            raise Failed(str(error)) from None
        dockerfile = os.path.join(workdir, "Dockerfile.vpspilot")
        with open(dockerfile, "w") as handle:
            handle.write(plan.dockerfile)
        buildpacks.write_dockerignore(context)
        method = plan.stack
        emit("step", f"No Dockerfile found: detected {plan.stack}")
        for line in plan.dockerfile.splitlines():
            emit("output", f"  {line}")
        for note in plan.notes:
            emit("warn", note)
        if plan.kind == "php":
            if not spec["env"].get("APP_KEY"):
                emit(
                    "warn",
                    "Laravel needs an APP_KEY: run `php artisan key:generate --show` "
                    "and add the result to the app's variables, as a secret.",
                )
            if not spec["workers"]:
                emit(
                    "info",
                    "Queue workers and the scheduler run beside the app as workers "
                    "(php artisan queue:work, php artisan schedule:work): add them "
                    "in the app's settings.",
                )
    # The deployment id keeps each build distinct for rollbacks, even when
    # settings changed but the commit didn't.
    image = f"{IMAGE_PREFIX}/{spec['app']}:{sha[:12]}-{spec['deployment_id'][:6]}"
    emit("step", f"Building {image}")
    before = _dangling()
    # --force-rm: the classic builder otherwise keeps the failed step's
    # container, which pins its layers.
    cmd = ["docker", "build", "--force-rm", "-t", image, "-f", dockerfile]
    for key in build_args:
        cmd += ["--build-arg", key]
    env = {
        **_git_env(),
        **_builder_env(),
        **{k: spec["env"][k] for k in build_args},
    }
    # --pull: a cached base image (node:22, python:3.12…) would otherwise
    # never pick up security releases.
    code, tail = _stream([*cmd, "--pull", context], emit, BUILD_TIMEOUT, env=env)
    if code != 0 and _pull_refused(tail):
        # Registry rate limits, no network, or a base image that only exists
        # locally: build from what is cached rather than failing.
        emit("warn", "Couldn't fetch the newest base image; using the cached one")
        code, tail = _stream([*cmd, context], emit, BUILD_TIMEOUT, env=env)
    if code != 0:
        # The classic builder keeps every finished step as an image; a failed
        # build would leave them behind on every push.
        for layer in _dangling() - before:
            _run(["docker", "image", "rm", layer], timeout=60)
        reason = buildpacks.explain(tail)
        raise Failed("The image build failed" + (f". {reason}" if reason else ""))
    return image, method


def _dangling() -> set[str]:
    code, out = _run(
        ["docker", "images", "-q", "--no-trunc", "--filter", "dangling=true"],
        timeout=30,
    )
    return set(out.split()) if code == 0 else set()


def _discard_image(image: str, live: str) -> None:
    """Remove a build that never went live (and its layers), so failed
    deployments don't fill the disk."""
    code, out = _run(["docker", "inspect", "-f", "{{.Config.Image}}", live], timeout=15)
    if code == 0 and out.strip() == image:
        return
    _run(["docker", "image", "rm", image], timeout=120)


def _pull(image: str, pull: bool, emit: Emit) -> None:
    if pull:
        emit("step", f"Pulling {image}")
        code, tail = _stream(["docker", "pull", image], emit, PULL_TIMEOUT)
        if code != 0:
            raise Failed(f"Couldn't pull {image}")
    elif _run(["docker", "image", "inspect", image], timeout=15)[0] != 0:
        raise Failed(f"{image} is no longer on the server")


def _write_env_file(workdir: str, deployment_id: str, env: dict[str, str]) -> str:
    path = os.path.join(workdir, f"env-{deployment_id}")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        for key, value in env.items():
            handle.write(f"{key}={value}\n")
    return path


def deploy(args: dict[str, Any], emit: Emit) -> dict[str, Any]:
    """Run one deployment. Returns {"exit_code", "output", "result"}."""
    spec = validate(args)
    # Mask secret values wherever output is shown; plain values stay readable.
    redact = Redactor(
        [spec["env"][k] for k in spec["secret_keys"]]
        + ([spec["git_token"]] if spec["git_token"] else [])
    )

    def say(level: str, message: str) -> None:
        emit(level, redact(message))

    app = spec["app"]
    if spec["runtime"] != "docker":
        return _deploy_other(spec, say, redact)
    live = f"vp-{app}"
    candidate = f"vp-{app}-candidate"
    previous = f"vp-{app}-previous"
    workdir = os.path.join(APPS_DIR, app)
    os.makedirs(workdir, mode=0o700, exist_ok=True)
    os.chmod(APPS_DIR, 0o700)
    env_file = None
    sha = message = method = None
    built = None  # an image this deployment built (discarded if it fails)
    standing_in = False  # the candidate serves the domain during the swap
    try:
        if shutil.which("docker") is None:
            raise Failed("Docker isn't installed on this server")
        if not spec["build_only"]:
            _check_port(spec["host_port"], {live, previous, candidate}, say)
        if _run(["docker", "network", "inspect", NETWORK], timeout=15)[0] != 0:
            _run(["docker", "network", "create", NETWORK], timeout=30)
        source = spec["source"]
        if source["type"] == "git":
            if shutil.which("git") is None:
                raise Failed("git isn't installed on this server")
            sha, message = _fetch(spec, workdir, say)
            image, method = _build(spec, workdir, sha, say)
            built = image
        else:
            method = "Container image"
            image = source["image"]
            _pull(image, source["pull"], say)
        if spec["build_only"]:
            say("step", f"Ready to release: {image}")
            return {
                "exit_code": 0,
                "output": "",
                "result": {
                    "commit_sha": sha,
                    "commit_message": message,
                    "image_ref": image,
                    "build_plan": method,
                },
            }

        env_file = _write_env_file(workdir, spec["deployment_id"], spec["env"])

        # Migrations etc.: a one-off container of the new image, before it serves.
        if spec.get("release_command") and not (
            source["type"] == "image" and not source["pull"]  # rollbacks
        ):
            run_release_command(
                [
                    "docker", "run", "--rm", "--network", NETWORK,
                    "--env-file", env_file,
                    *_data_mount(spec),
                    "--label", f"vpspilot.app={app}",
                    image, "sh", "-c", spec["release_command"],
                ],
                say,
            )  # fmt: skip

        # 1. Candidate on a random loopback port: the live app is untouched.
        say("step", "Starting a candidate container")
        _remove(candidate)
        publish = f"127.0.0.1::{spec['container_port']}"
        code, out = _run(_run_args(spec, candidate, image, env_file, publish))
        if code != 0:
            raise Failed(f"Couldn't start the container: {_docker_error(redact(out))}")
        port = _loopback_port(candidate, spec["container_port"])
        if port is None:
            _container_logs(candidate, say, redact)
            _remove(candidate)
            raise Failed("The container didn't start")
        say(
            "step",
            f"Health check {spec['health_path']} (up to {spec['health_timeout']}s)",
        )
        if not _healthy(
            candidate, port, spec["health_path"], spec["health_timeout"], say
        ):
            _container_logs(candidate, say, redact)
            _remove(candidate)
            raise Failed(
                "The new version failed its health check; the live version is unchanged"
            )
        had_live = _container_exists(live)
        if had_live:
            standing_in = _hand_over(candidate, live)
        if not standing_in:
            _remove(candidate)

        # 2. Swap: keep the old container (stopped) until the new one is healthy.
        say("step", f"Releasing on port {spec['host_port']}")
        if had_live:
            _remove(previous)
            _run(["docker", "rename", live, previous])
            _run(["docker", "stop", "-t", "10", previous], timeout=30)
        host_ip = "127.0.0.1" if spec.get("private_port") else "0.0.0.0"
        publish = f"{host_ip}:{spec['host_port']}:{spec['container_port']}"
        args_live = _run_args(spec, live, image, env_file, publish)
        args_live[2:2] = ["--restart", "unless-stopped"]
        code, out = _run(args_live)
        ok = code == 0 and _healthy(
            live,
            spec["host_port"],
            spec["health_path"],
            min(spec["health_timeout"], 60),
            say,
        )
        if not ok:
            reason = (
                _docker_error(redact(out))
                if code != 0
                else "The new version failed its health check after release."
            )
            if code == 0:
                _container_logs(live, say, redact)
            _remove(live)
            if had_live:
                say("warn", "Restoring the previous version")
                _run(["docker", "rename", previous, live])
                _run(["docker", "start", live])
            raise Failed(
                f"{reason} "
                + (
                    "The previous version was restored."
                    if had_live
                    else "Nothing was released."
                )
            )
        if had_live:
            _remove(previous)
        _start_workers(spec, image, env_file, say, redact)
        _prune_images(app, image)
        say("step", f"Live on port {spec['host_port']}")
        return {
            "exit_code": 0,
            "output": "",
            "result": {
                "commit_sha": sha,
                "commit_message": message,
                "image_ref": image,
                "build_plan": method,
            },
        }
    except Failed as error:
        say("error", str(error))
        if built:
            _discard_image(built, live)
        return {
            "exit_code": 1,
            "output": "",
            "error": str(error),
            "result": {
                "commit_sha": sha,
                "commit_message": message,
                "build_plan": method,
            },
        }
    finally:
        if standing_in:
            _retire(candidate)
        if env_file and os.path.exists(env_file):
            os.unlink(env_file)


RELEASE_TIMEOUT = 15 * 60


def _data_mount(spec: dict[str, Any]) -> list[str]:
    if not spec.get("data_path"):
        return []
    return ["-v", f"vp-{spec['app']}-data:{spec['data_path']}"]


def run_release_command(
    cmd: list[str], say: Emit, env: dict[str, str] | None = None
) -> None:
    """The app's release command (migrations and the like), run with the new
    version's code and environment before it takes traffic. Raises Failed."""
    say("step", "Running the release command")
    code, tail = _stream(cmd, say, RELEASE_TIMEOUT, env=env)
    if code != 0:
        last = next((line for line in reversed(tail) if line.strip()), "")
        detail = f": {last[:200]}" if last else ""
        raise Failed(
            f"The release command failed (exit {code}){detail}. "
            "Nothing was released; the live version is unchanged."
        )


def worker_containers(app: str) -> list[str]:
    code, out = _run(
        [
            "docker", "ps", "-a",
            "--filter", f"label=vpspilot.app={app}",
            "--filter", "label=vpspilot.worker",
            "--format", "{{.Names}}",
        ],
        timeout=15,
    )  # fmt: skip
    return out.split() if code == 0 else []


def _start_workers(
    spec: dict[str, Any], image: str, env_file: str, say: Emit, redact: Redactor
) -> None:
    """Workers (queue consumers, the scheduler...) run the released image
    beside the app, one container each, with its variables and data folder;
    Docker restarts them if they stop. The previous ones get to finish their
    current job first. A worker that won't run doesn't undo the release: the
    app itself is already live."""
    app = spec["app"]
    old = worker_containers(app)
    if old:
        say("step", "Stopping the previous workers")
        _run(
            ["docker", "stop", "-t", str(WORKER_STOP_SECONDS), *old],
            timeout=WORKER_STOP_SECONDS + 60,
        )
        for name in old:
            _remove(name)
    started = []
    for worker in spec["workers"]:
        name = f"vp-{app}-worker-{worker['name']}"
        cmd = [
            "docker", "run", "-d", "--name", name,
            "--restart", "unless-stopped",
            # An image's HEALTHCHECK probes the web process, which a worker isn't.
            "--no-healthcheck",
            "--network", NETWORK,
            "--env-file", env_file,
            "--label", f"vpspilot.app={app}",
            "--label", f"vpspilot.deployment={spec['deployment_id']}",
            "--label", f"vpspilot.worker={worker['name']}",
            "--log-opt", "max-size=10m",
            "--log-opt", "max-file=3",
            *_data_mount(spec),
        ]  # fmt: skip
        if spec["cpus"]:
            cmd += ["--cpus", spec["cpus"]]
        if spec["memory"]:
            cmd += ["--memory", spec["memory"]]
        code, out = _run([*cmd, image, "sh", "-c", worker["command"]])
        if code != 0:
            say(
                "warn",
                f"Worker {worker['name']} didn't start: {_docker_error(redact(out))}",
            )
            continue
        started.append((worker["name"], name))
        say("step", f"Started worker {worker['name']}: {worker['command']}")
    if started:
        time.sleep(3)  # long enough to catch a command that exits at once
    for label, name in started:
        if not _running(name):
            say(
                "warn",
                f"Worker {label} stopped right after starting (Docker keeps "
                "restarting it). Its output:",
            )
            _container_logs(name, say, redact)


def _hand_over(candidate: str, live: str) -> bool:
    """Let the healthy candidate answer to the app's name on the private
    network too, so the proxy reaches it while the live container is
    replaced: requests through the app's domains never find nobody home."""
    _run(["docker", "network", "disconnect", NETWORK, candidate], timeout=30)
    code, _ = _run(
        ["docker", "network", "connect", "--alias", live, NETWORK, candidate],
        timeout=30,
    )
    return code == 0


def _retire(candidate: str) -> None:
    """Stop gracefully (finishing requests in flight), then remove."""
    _run(["docker", "stop", "-t", "10", candidate], timeout=30)
    _remove(candidate)


def _deploy_other(spec: dict[str, Any], say: Emit, redact: Redactor) -> dict[str, Any]:
    from vpspilot_agent import compose, native

    module = native if spec["runtime"] == "systemd" else compose
    workdir = os.path.join(APPS_DIR, spec["app"])
    os.makedirs(workdir, mode=0o700, exist_ok=True)
    os.chmod(APPS_DIR, 0o700)
    try:
        if spec["runtime"] == "compose" and shutil.which("docker") is None:
            raise Failed("Docker isn't installed on this server")
        if spec["source"]["type"] == "git" and shutil.which("git") is None:
            raise Failed("git isn't installed on this server")
        result = module.deploy(spec, say, redact)
        return {"exit_code": 0, "output": "", "result": result}
    except Failed as error:
        say("error", str(error))
        return {
            "exit_code": 1,
            "output": "",
            "error": str(error),
            "result": {"build_plan": f"{spec['runtime']}"},
        }
    except OSError as error:
        say("error", f"{type(error).__name__}: {error}")
        return {"exit_code": 1, "output": "", "error": str(error)[:400]}


def remove(args: dict[str, Any], emit: Emit) -> dict[str, Any]:
    from vpspilot_agent import compose, native

    app = _match(APP_RE, args.get("app"), "app name")
    native.remove(app, emit)
    if shutil.which("docker") is not None:
        code, out = _run(
            ["docker", "ps", "-a", "-q", "--filter", f"label=vpspilot.app={app}"],
            timeout=15,
        )
        for container in out.split() if code == 0 else []:
            _remove(container)
        for name in (f"vp-{app}", f"vp-{app}-candidate", f"vp-{app}-previous"):
            _remove(name)
        code, out = _run(
            [
                "docker",
                "image",
                "ls",
                f"{IMAGE_PREFIX}/{app}",
                "--format",
                "{{.Repository}}:{{.Tag}}",
            ],
            timeout=30,
        )
        for ref in out.split() if code == 0 else []:
            _run(["docker", "image", "rm", "-f", ref], timeout=60)
        if compose.available():
            compose.remove(app, emit)
        if _run(["docker", "volume", "inspect", f"vp-{app}-data"], timeout=15)[0] == 0:
            emit(
                "info",
                f"Kept the data volume vp-{app}-data. Remove it with "
                f"docker volume rm vp-{app}-data when you no longer need it.",
            )
    shutil.rmtree(os.path.join(APPS_DIR, app), ignore_errors=True)
    emit("info", f"Removed {app}")
    return {"exit_code": 0, "output": f"Removed {app}"}


SINCE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$")
MAX_LOG_JSON = 60 * 1024  # stays under the control plane's output limit
MAX_LOG_LINE = 2000


def _ts_key(ts: str) -> str:
    # Docker trims trailing zeros from the fraction; pad so strings sort.
    head, dot, frac = ts.rstrip("Z").partition(".")
    return f"{head}.{frac.ljust(9, '0')}"


def app_logs(args: dict[str, Any]) -> dict[str, Any]:
    """The app container's recent output as JSON:
    {"state", "started_at", "restarts", "lines": [{"t", "s", "m"}]}."""
    app = _match(APP_RE, args.get("app"), "app name")
    lines = args.get("lines", 200)
    if not isinstance(lines, int) or isinstance(lines, bool) or not 1 <= lines <= 1000:
        raise Rejected("lines must be 1-1000")
    since = args.get("since")
    if since is not None:
        _match(SINCE_RE, since, "since")
    runtime = args.get("runtime", "docker")
    if runtime not in RUNTIMES:
        raise Rejected("invalid runtime")
    if runtime == "systemd":
        from vpspilot_agent import native

        state, started, restarts = native.status(app)
        body = {
            "state": state,
            "started_at": started,
            "restarts": restarts,
            "lines": native.logs(app, lines, since) if state != "missing" else [],
        }
        text = json.dumps(body)
        while len(text) > MAX_LOG_JSON and body["lines"]:
            body["lines"] = body["lines"][len(body["lines"]) // 4 + 1 :]
            text = json.dumps(body)
        return {"exit_code": 0, "output": text}
    name = f"vp-{app}"
    if runtime == "compose":
        service = _match(SERVICE_RE, args.get("service"), "service")
        name = f"vp-{app}-{service}-1"
    elif args.get("worker") is not None:
        name = f"vp-{app}-worker-{_match(WORKER_RE, args.get('worker'), 'worker')}"
    code, out = _run(
        [
            "docker",
            "inspect",
            "-f",
            "{{.State.Status}}|{{.State.StartedAt}}|{{.RestartCount}}",
            name,
        ],
        timeout=15,
    )
    if code != 0:
        body = {"state": "missing", "started_at": None, "restarts": 0, "lines": []}
        return {"exit_code": 0, "output": json.dumps(body)}
    state, started, restarts = (out.strip().split("|") + ["", "", "0"])[:3]
    cmd = ["docker", "logs", "--timestamps", "--tail", str(lines)]
    if since:
        cmd += ["--since", since]
    try:
        done = subprocess.run(
            [*cmd, name],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=30,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return {"exit_code": 124, "output": "", "error": "Reading logs timed out"}
    entries = []
    # stdout and stderr come back separately; merge them by timestamp.
    for stream, text in (("out", done.stdout), ("err", done.stderr)):
        for line in text.splitlines():
            ts, _, message = line.partition(" ")
            if SINCE_RE.fullmatch(ts):
                entries.append({"t": ts, "s": stream, "m": message[:MAX_LOG_LINE]})
    entries.sort(key=lambda e: _ts_key(e["t"]))
    entries = entries[-lines:]
    body = {
        "state": state,
        "started_at": started or None,
        "restarts": int(restarts) if restarts.isdigit() else 0,
        "lines": entries,
    }
    text = json.dumps(body)
    while len(text) > MAX_LOG_JSON and body["lines"]:
        body["lines"] = body["lines"][len(body["lines"]) // 4 + 1 :]
        text = json.dumps(body)
    return {"exit_code": 0, "output": text}


STREAMING: dict[str, Callable[[dict[str, Any], Emit], dict[str, Any]]] = {
    "app.deploy": deploy,
    "app.remove": remove,
}
