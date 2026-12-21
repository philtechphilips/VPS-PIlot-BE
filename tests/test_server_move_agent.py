"""The agent's side of a server move: forwarding in the proxy, a database
volume copied whole, Redis logins carried along, images and code."""

import io
import json
import os
import subprocess
import tarfile

import pytest
from vpspilot_agent import databases as dbs
from vpspilot_agent import deploy as d
from vpspilot_agent import moving, proxy
from vpspilot_agent.errors import Rejected


def _render(sites, trusted=None):
    return proxy.render(
        proxy._sites({"sites": sites}),
        None,
        "172.18.0.1",
        proxy._trusted({"trusted": trusted or []}),
    )


def test_the_old_server_forwards_visitors_over_https():
    text = _render(
        [{"host": "shop.example.com", "tls": "auto", "forward_to": "116.203.20.20"}]
    )
    assert "reverse_proxy https://116.203.20.20:443 {" in text
    assert "tls_server_name shop.example.com" in text
    assert "header_up Host {host}" in text
    # Certificate checks for the name go on to the new server.
    assert "http://shop.example.com {" in text
    assert "reverse_proxy 116.203.20.20:80" in text
    # Logged, so the control plane sees when nobody comes any more.
    assert "format json" in text


def test_ipv6_and_wildcards_are_forwarded_too():
    text = _render(
        [
            {"host": "*.example.com", "tls": "auto", "forward_to": "2a01:4f8:c17::1"},
            {"host": "lab.example.com", "tls": "internal", "forward_to": "10.0.0.2"},
        ]
    )
    assert "reverse_proxy https://[2a01:4f8:c17::1]:443 {" in text
    assert "tls_server_name {http.request.host}" in text
    assert "tls_insecure_skip_verify" in text  # its certificate is self-signed


def test_before_the_switch_only_certificate_checks_go_on():
    text = _render(
        [
            {"host": "shop.example.com", "tls": "auto", "upstream": "vp-shop:3000",
             "acme_to": "116.203.20.20"},
            {"host": "www.example.com", "tls": "auto",
             "redirect_to": "shop.example.com", "acme_to": "116.203.20.20"},
            {"host": "lab.example.com", "tls": "internal", "upstream": "vp-lab:1",
             "acme_to": "116.203.20.20"},
        ]
    )  # fmt: skip
    assert "reverse_proxy vp-shop:3000" in text
    assert text.count("handle /.well-known/acme-challenge/*") == 2  # not internal TLS


def test_the_new_server_believes_the_old_one():
    text = _render(
        [{"host": "shop.example.com", "tls": "auto", "upstream": "vp-shop:3000",
          "allow": ["1.2.3.4"]}],
        trusted=["95.217.10.10"],
    )  # fmt: skip
    assert "trusted_proxies static 95.217.10.10" in text
    assert "@blocked not client_ip 1.2.3.4" in text


@pytest.mark.parametrize(
    "address", ["127.0.0.1", "169.254.169.254", "0.0.0.0", "::1", "not-an-ip"]
)
def test_forwarding_never_goes_to_odd_places(address):
    with pytest.raises(Rejected):
        proxy._sites(
            {"sites": [{"host": "a.example.com", "tls": "auto", "forward_to": address}]}
        )
    with pytest.raises(Rejected):
        proxy._trusted({"trusted": [address]})


def _archive(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name)
            info.uid, info.gid = 70, 70
            if kind == "dir":
                info.type, info.mode = tarfile.DIRTYPE, 0o700
                tar.addfile(info)
            elif kind == "link":
                info.type, info.linkname = tarfile.SYMTYPE, data
                tar.addfile(info)
            else:
                info.size, info.mode = len(data), 0o600
                tar.addfile(info, io.BytesIO(data))
    buffer.seek(0)
    return tarfile.open(fileobj=buffer, mode="r:gz")


def test_a_database_volume_is_filled_with_its_owners(tmp_path, monkeypatch):
    monkeypatch.setattr(dbs, "DATA_DIR", str(tmp_path / "db"))
    chowned = []
    monkeypatch.setattr(os, "chown", lambda path, uid, gid: chowned.append((uid, gid)))
    root = tmp_path / "volume"
    root.mkdir()
    tar = _archive(
        [
            ("data", None, "dir"),
            ("data/base", None, "dir"),
            ("data/base/1", b"rows", "file"),
            (moving.USERS, b"user app on #abc ~* &* +@all\nrequirepass nope\n", "file"),
        ]
    )
    files, size = moving._fill_volume(tar, str(root), "cache")
    assert (files, size) == (1, 4)
    assert (root / "base" / "1").read_bytes() == b"rows"
    assert oct(root.stat().st_mode & 0o777) == "0o700"
    assert (70, 70) in chowned
    # Only the ACL user lines are kept, for db.create.
    saved = (tmp_path / "db" / "cache" / moving.MOVED_USERS).read_text()
    assert saved == "user app on #abc ~* &* +@all\n"


def test_a_database_archive_cant_write_elsewhere(tmp_path):
    root = tmp_path / "volume"
    root.mkdir()
    with pytest.raises(OSError):
        moving._fill_volume(
            _archive([("../etc/passwd", b"x", "file")]), str(root), "main"
        )
    with pytest.raises(OSError):
        moving._fill_volume(
            _archive([("data/../../x", b"x", "file")]), str(root), "main"
        )


def test_redis_keeps_its_logins_on_the_new_server(tmp_path):
    workdir = tmp_path / "cache"
    workdir.mkdir()
    (workdir / "moved-users").write_text(
        "user app on #abc ~* &* +@all\nuser default on nopass\nsave 60 1\n"
    )
    assert dbs._moved_users(str(workdir)) == "user app on #abc ~* &* +@all\n"
    assert not (workdir / "moved-users").exists()  # used once
    assert dbs._moved_users(str(workdir)) == ""


def test_redis_users_are_read_from_the_config(tmp_path, monkeypatch):
    monkeypatch.setattr(dbs, "DATA_DIR", str(tmp_path))
    (tmp_path / "cache").mkdir()
    (tmp_path / "cache" / "redis.conf").write_text(
        "requirepass secret\nappendonly yes\nuser app on #abc ~* &* +@all\n"
    )
    assert moving._redis_users("cache") == b"user app on #abc ~* &* +@all\n"
    assert moving._redis_users("other") is None


def _saved(names):
    """What `docker save` writes, gzipped as a move packs it."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for arc, data in [*names.items(), ("blobs/sha256/ab", b"layer")]:
            raw = data if isinstance(data, bytes) else json.dumps(data).encode()
            info = tarfile.TarInfo(arc)
            info.size = len(raw)
            tar.addfile(info, io.BytesIO(raw))
    buf.seek(0)
    return buf


IMAGE = "vpspilot/shop:c0ffee123456-ab12cd"
SAVED = {
    "manifest.json": [{"Config": "x", "RepoTags": [IMAGE], "Layers": []}],
    "index.json": {
        "manifests": [
            {
                "annotations": {
                    "io.containerd.image.name": f"docker.io/{IMAGE}",
                    "org.opencontainers.image.ref.name": "c0ffee123456-ab12cd",
                }
            }
        ]
    },
    "repositories": {"vpspilot/shop": {"c0ffee123456-ab12cd": "ab"}},
}


def test_only_the_apps_own_image_is_copied():
    assert moving._image({"app": "shop", "image": IMAGE}) == IMAGE
    for image in ("nginx:latest", "vpspilot/other:abc", "vpspilot/shop", "postgres:16"):
        with pytest.raises(Rejected):
            moving._image({"app": "shop", "image": image})
    with pytest.raises(Rejected):
        moving._image({"app": "shop", "image": IMAGE, "runtime": "systemd"})


def test_an_image_archive_is_loaded_only_if_it_names_that_image():
    moving._image_names(_saved(SAVED), IMAGE)
    # Anything that would retag another image (a database's, say) is refused.
    for names in (
        {**SAVED, "manifest.json": [{"RepoTags": [IMAGE, "postgres:16"]}]},
        {"manifest.json": [{"RepoTags": ["vpspilot/shop:other"]}]},
        {
            **SAVED,
            "index.json": {
                "manifests": [{"annotations": {"io.containerd.image.name": "redis:7"}}]
            },
        },
        {**SAVED, "repositories": {"postgres": {"16": "ab"}}},
        {"repositories": {"vpspilot/shop": {"c0ffee123456-ab12cd": "ab"}}},
    ):
        with pytest.raises(OSError):
            moving._image_names(_saved(names), IMAGE)


def test_a_refused_image_archive_never_reaches_docker(tmp_path, monkeypatch):
    path = tmp_path / "in"
    path.write_bytes(
        _saved({"manifest.json": [{"RepoTags": ["postgres:16"]}]}).getvalue()
    )
    calls = []
    monkeypatch.setattr(moving.subprocess, "run", lambda *a, **k: calls.append(a))
    events = []
    fd = os.open(path, os.O_RDONLY)
    done = moving._unpack_image(
        {"app": "shop", "image": IMAGE}, fd, lambda *e: events.append(e)
    )
    assert done["exit_code"] == 1 and "other images" in done["error"]
    assert calls == []


def _git(*args, cwd=None):
    done = subprocess.run(
        ["git", "-c", "protocol.file.allow=always", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
        env={
            "PATH": os.environ["PATH"],
            "HOME": str(cwd or "/nonexistent"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@example.com",
            "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@example.com",
        },
    )  # fmt: skip
    return done.stdout.strip()


def test_an_apps_code_moves_without_its_repository(tmp_path, monkeypatch):
    """Bundled from the copy the old server's deploys fetched; on the new one
    the deploy finds the commit there and never asks the repository."""
    upstream = tmp_path / "upstream"
    upstream.mkdir()
    _git("init", "-q", cwd=upstream)
    for n in range(3):
        (upstream / f"file{n}").write_text(str(n))
        _git("add", ".", cwd=upstream)
        _git("commit", "-qm", f"change {n}", cwd=upstream)
    commit = _git("rev-parse", "HEAD", cwd=upstream)
    old, new, out = tmp_path / "old", tmp_path / "new", tmp_path / "out"
    src = old / "shop" / "src"
    src.mkdir(parents=True)
    _git("init", "-q", cwd=src)
    _git("fetch", "-q", "--depth", "1", f"file://{upstream}", commit, cwd=src)
    _git("checkout", "-q", "FETCH_HEAD", cwd=src)
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    monkeypatch.setattr(d, "_git_env", lambda: dict(env))
    monkeypatch.setattr(moving.transfers, "OUT_DIR", str(out))
    monkeypatch.setattr(moving, "_hand_to_agent", lambda path: None)
    monkeypatch.setattr(d, "APPS_DIR", str(old))
    packed = moving.pack(
        {"kind": "source", "app": "shop", "commit": commit, "job_id": "a" * 32},
        lambda *_: None,
    )
    assert packed["exit_code"] == 0, packed
    assert _git("for-each-ref", cwd=src) == ""  # nothing left behind

    monkeypatch.setattr(d, "APPS_DIR", str(new))
    new.mkdir()
    fd = os.open(packed["result"]["path"], os.O_RDONLY)
    done = moving._unpack_source({"app": "shop", "commit": commit}, fd, lambda *_: None)
    assert done["exit_code"] == 0, done
    events = []
    spec = {
        "source": {"url": "https://github.com/acme/private", "ref": commit},
        "git_token": None,
    }
    sha, message = d._fetch(spec, str(new / "shop"), lambda *e: events.append(e))
    assert (sha, message) == (commit, "change 2")
    assert ("step", f"{commit[:12]} is already on this server") in events
    assert (new / "shop" / "src" / "file2").read_text() == "2"

    # An archive of another commit is refused.
    fd = os.open(packed["result"]["path"], os.O_RDONLY)
    other = moving._unpack_source(
        {"app": "shop", "commit": "f" * 40}, fd, lambda *_: None
    )
    assert other["exit_code"] == 1 and "isn't shop's code" in other["error"]
