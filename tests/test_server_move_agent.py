"""The agent's side of a server move: forwarding in the proxy, a database
volume copied whole, Redis logins carried along."""

import io
import os
import tarfile

import pytest
from vpspilot_agent import databases as dbs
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
