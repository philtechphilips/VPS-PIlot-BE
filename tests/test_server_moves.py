"""Moving everything a server runs to another one: apps, databases (copied
whole), files and domains, with the old server forwarding until DNS moves."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.orm import Session

from app.apps.models import Application, Deployment, RequestMetric
from app.core import artifacts
from app.databases import service as databases
from app.databases.models import DatabaseInstance
from app.domains import service as domains
from app.domains.models import Domain
from app.servers import moving
from app.servers.models import Server, ServerMove
from tests.test_apps import APPS, complete, git_app
from tests.test_databases import finish, managed, secrets_for
from tests.test_jobs import claim
from tests.test_runtimes import _agent
from tests.test_servers import enrolled_agent

SERVERS = "/api/v1/servers"
OLD_IP, NEW_IP = "95.217.10.10", "116.203.20.20"


@pytest.fixture(autouse=True)
def _dns(monkeypatch):
    """Every name points at the old server, unless a test says otherwise."""
    answers = {"default": [OLD_IP]}
    monkeypatch.setattr(
        moving, "_resolve", lambda host: answers.get(host, answers["default"])
    )
    return answers


def _claim(client, agent):
    """The next job, past the ones that follow any deploy (security scan)."""
    while True:
        job = claim(client, agent)
        if job is None or job["type"] != "apps.audit":
            return job
        complete(client, agent, job["id"])


def _server(db: Session, server_id: str, ip: str, version="1.1.14") -> None:
    _agent(db, server_id, version)
    server = db.get(Server, server_id)
    server.ip_addresses = [ip, "10.0.0.5"]
    server.arch = "x86_64"
    server.capabilities = {"docker": True, "systemd": True}
    db.commit()


def _setup(client, admin_headers, db):
    instance, src_agent, src = managed(client, admin_headers)
    _server(db, src, OLD_IP)
    app = client.post(
        APPS, json=git_app(src, deploy=False, env=[]), headers=admin_headers
    ).json()
    row = db.get(Application, app["id"])
    row.data_path = "/data"
    deployment = Deployment(
        id="e" * 32, application_id=row.id, server_id=src, status="succeeded",
        trigger="manual", requested_ref="main", commit_sha="c" * 40,
        image_ref="vpspilot/shop:old", created_by="t", spec={},
    )  # fmt: skip
    db.add(deployment)
    row.current_deployment_id = deployment.id
    db.add(Domain(id="d" * 32, hostname="shop.example.com", server_id=src,
                  application_id=row.id, tls_mode="auto", status="active",
                  created_by="t"))  # fmt: skip
    db.commit()
    dst, dst_agent = enrolled_agent(client, admin_headers, name="web-2")
    _server(db, dst, NEW_IP)
    return app, instance, src, src_agent, dst, dst_agent


def _move(client, headers, src):
    return client.get(f"{SERVERS}/{src}/move", headers=headers).json()["move"]


def _prepare(
    client, admin_headers, db, src, src_agent, dst, dst_agent, image_copies=True
):
    """Start the move and get through the images and the certificates."""
    started = client.post(
        f"{SERVERS}/{src}/move", json={"target_server_id": dst}, headers=admin_headers
    )
    assert started.status_code == 202, started.text
    assert started.json()["status"] == "preparing"

    # The old proxy passes certificate checks on; the new one serves the
    # domain already.
    job = _claim(client, src_agent)
    assert job["type"] == "proxy.apply"
    assert job["payload"]["sites"][0]["acme_to"] == NEW_IP
    complete(client, src_agent, job["id"])
    job = _claim(client, dst_agent)
    assert job["type"] == "proxy.apply"
    assert job["payload"]["sites"][0]["upstream"] == "vp-shop:3000"
    complete(client, dst_agent, job["id"])

    # The image the Docker app runs is copied over as it is...
    job = _claim(client, src_agent)
    assert job["type"] == "move.pack"
    assert job["payload"] == {
        "kind": "image", "name": None, "app": "shop", "runtime": "docker",
        "image": "vpspilot/shop:old", "commit": None, "restart": True,
    }  # fmt: skip
    if image_copies:
        upload = client.put(
            f"/agent/v1/jobs/{job['id']}/artifact", content=b"img", headers=src_agent
        )
        assert upload.status_code == 202, upload.text
        complete(client, src_agent, job["id"])
        image_pack = job["id"]
        job = _claim(client, dst_agent)
        assert job["type"] == "move.unpack" and job["payload"]["kind"] == "image"
        assert job["payload"]["from_job"] == image_pack
        assert job["payload"]["image"] == "vpspilot/shop:old"
        complete(
            client, dst_agent, job["id"], result={"image_ref": "vpspilot/shop:old"}
        )
        assert not artifacts.exists(f"{image_pack}.out")
    else:
        # ...or, if that fails, built ahead on the new server at the live
        # commit, with its variables.
        finish(client, src_agent, job["id"], ok=False, error="no space left")
        # Its code at the live commit comes along, so the new server needn't
        # reach the repository...
        job = _claim(client, src_agent)
        assert job["type"] == "move.pack" and job["payload"]["kind"] == "source"
        assert job["payload"]["commit"] == "c" * 40
        client.put(
            f"/agent/v1/jobs/{job['id']}/artifact", content=b"code", headers=src_agent
        )
        complete(client, src_agent, job["id"])
        job = _claim(client, dst_agent)
        assert job["type"] == "move.unpack" and job["payload"]["kind"] == "source"
        complete(client, dst_agent, job["id"], result={"commit": "c" * 40})
        job = _claim(client, dst_agent)
        assert job["type"] == "app.deploy" and job["payload"]["build_only"] is True
        assert job["payload"]["source"]["ref"] == "c" * 40
        reply = client.get(f"/agent/v1/jobs/{job['id']}/secrets", headers=dst_agent)
        assert reply.status_code == 200 and "env" in reply.json()
        complete(
            client, dst_agent, job["id"],
            result={"image_ref": "vpspilot/shop:new", "commit_sha": "c" * 40},
        )  # fmt: skip

    # Its certificate is there before the switch.
    job = _claim(client, dst_agent)
    assert job["type"] == "proxy.status"
    assert job["payload"]["hosts"] == ["shop.example.com"]
    finish(
        client, dst_agent, job["id"],
        output={"running": True,
                "certificates": [{"host": "shop.example.com", "ok": True}]},
    )  # fmt: skip


def test_a_whole_server_moves(client, admin_headers, db: Session):
    app, instance, src, src_agent, dst, dst_agent = _setup(client, admin_headers, db)
    plan = client.get(f"{SERVERS}/{src}/move", headers=admin_headers).json()["plan"]
    assert [a["name"] for a in plan["apps"]] == ["shop"]
    assert [d["name"] for d in plan["databases"]] == ["main"]
    assert plan["domains"] == ["shop.example.com"]
    assert plan["targets"][0]["address"] == NEW_IP
    assert plan["targets"][0]["blockers"] == []

    _prepare(client, admin_headers, db, src, src_agent, dst, dst_agent)
    assert _move(client, admin_headers, src)["status"] == "switching"

    # The switch: the old apps stop...
    job = _claim(client, src_agent)
    assert job["type"] == "move.apps"
    assert job["payload"] == {
        "apps": [{"app": "shop", "runtime": "docker"}],
        "action": "stop",
    }
    complete(client, src_agent, job["id"])
    # The app can't be deployed meanwhile.
    refused = client.post(
        f"{APPS}/{app['id']}/deployments", json={}, headers=admin_headers
    )
    assert refused.status_code == 409

    # ...the database is copied whole, and stays stopped there...
    job = _claim(client, src_agent)
    assert job["type"] == "move.pack"
    assert job["payload"] == {
        "kind": "database", "name": "main", "app": None, "runtime": "docker",
        "image": None, "commit": None, "restart": False,
    }  # fmt: skip
    upload = client.put(
        f"/agent/v1/jobs/{job['id']}/artifact", content=b"volume", headers=src_agent
    )
    assert upload.status_code == 202, upload.text
    complete(client, src_agent, job["id"])
    pack_id = job["id"]
    job = _claim(client, dst_agent)
    assert job["type"] == "move.unpack" and job["payload"]["from_job"] == pack_id
    got = client.get(f"/agent/v1/jobs/{job['id']}/artifact", headers=dst_agent)
    assert got.status_code == 200 and got.content == b"volume"
    complete(client, dst_agent, job["id"])
    assert not artifacts.exists(f"{pack_id}.out")

    # ...and started on the new server with the same name and password.
    job = _claim(client, dst_agent)
    assert job["type"] == "db.create" and job["payload"]["name"] == "main"
    row = db.get(DatabaseInstance, instance["id"])
    not_its_job = client.get(f"/agent/v1/jobs/{job['id']}/secrets", headers=src_agent)
    assert not_its_job.status_code == 404

    assert secrets_for(client, dst_agent, job["id"])["password"] == databases._dec(
        row.admin_password
    )
    finish(client, dst_agent, job["id"])
    db.refresh(row)
    assert row.status == "running" and row.server_id == src  # until the hand-over

    # Its files are put in place first, so it starts on its own data...
    job = _claim(client, src_agent)
    assert job["type"] == "move.pack" and job["payload"]["app"] == "shop"
    client.put(f"/agent/v1/jobs/{job['id']}/artifact", content=b"f", headers=src_agent)
    complete(client, src_agent, job["id"])
    job = _claim(client, dst_agent)
    assert job["type"] == "move.unpack" and job["payload"]["kind"] == "files"
    complete(client, dst_agent, job["id"])

    # ...and it's released from the image copied over.
    job = _claim(client, dst_agent)
    assert job["type"] == "app.deploy" and job["payload"]["build_only"] is False
    assert job["payload"]["source"] == {
        "type": "image", "image": "vpspilot/shop:old", "pull": False,
    }  # fmt: skip
    complete(client, dst_agent, job["id"], result={"image_ref": "vpspilot/shop:old"})
    shop = db.get(Application, app["id"])
    db.refresh(shop)
    assert shop.server_id == dst
    live = db.get(Deployment, shop.current_deployment_id)
    assert live.server_id == dst and live.trigger == "move"

    # Everything belongs to the new server; the old one forwards visitors.
    move = _move(client, admin_headers, src)
    assert move["status"] == "forwarding", move
    db.refresh(row)
    assert row.server_id == dst
    assert db.get(Domain, "d" * 32).server_id == dst
    job = _claim(client, dst_agent)
    assert job["type"] == "proxy.apply"
    assert job["payload"]["trusted"] == [OLD_IP]
    assert job["payload"]["sites"][0]["upstream"] == "vp-shop:3000"
    complete(client, dst_agent, job["id"])
    job = _claim(client, src_agent)
    assert job["type"] == "proxy.apply"
    [site] = job["payload"]["sites"]
    assert site["host"] == "shop.example.com" and site["forward_to"] == NEW_IP
    assert site["upstream"] is None and site["acme_to"] is None
    complete(client, src_agent, job["id"])

    # Visitors the old server passes on tell us it's still reached; they're
    # not counted twice.
    minute = int(datetime.now(UTC).timestamp()) // 60 * 60
    row_in = {
        "host": "shop.example.com", "minute": minute, "requests": 3, "s2xx": 3,
        "s3xx": 0, "s4xx": 0, "s5xx": 0, "bytes": 10, "p50_ms": 1.0, "p95_ms": 2.0,
    }  # fmt: skip
    client.post("/agent/v1/requests", json={"rows": [row_in]}, headers=src_agent)
    assert db.query(RequestMetric).count() == 0
    assert _move(client, admin_headers, src)["last_forwarded"]

    # Finishing removes the old copies (the database's volume stays).
    done = client.post(f"{SERVERS}/{src}/move/finish", headers=admin_headers).json()
    assert done["status"] == "done"
    assert domains.desired_sites(db, src) == []
    jobs_left = [j for j in iter(lambda: _claim(client, src_agent), None)]
    kinds = {j["type"]: j["payload"] for j in jobs_left}
    assert kinds["app.remove"] == {"app": "shop"}
    assert kinds["db.remove"]["delete_data"] is False
    for job in jobs_left:
        complete(client, src_agent, job["id"])
    db.refresh(row)
    assert db.get(DatabaseInstance, instance["id"]) is not None  # still the record


def test_a_failed_switch_puts_everything_back(client, admin_headers, db: Session):
    app, instance, src, src_agent, dst, dst_agent = _setup(client, admin_headers, db)
    _prepare(
        client, admin_headers, db, src, src_agent, dst, dst_agent, image_copies=False
    )
    complete(client, src_agent, _claim(client, src_agent)["id"])  # stop
    job = _claim(client, src_agent)  # pack
    client.put(f"/agent/v1/jobs/{job['id']}/artifact", content=b"v", headers=src_agent)
    complete(client, src_agent, job["id"])
    complete(client, dst_agent, _claim(client, dst_agent)["id"])  # unpack
    job = _claim(client, dst_agent)
    assert job["type"] == "db.create"
    finish(client, dst_agent, job["id"], ok=False, error="didn't become ready")

    move = _move(client, admin_headers, src)
    assert move["status"] == "failed" and "didn't become ready" in move["error"]
    row = db.get(DatabaseInstance, instance["id"])
    db.refresh(row)
    assert row.server_id == src and row.status == "running"
    shop = db.get(Application, app["id"])
    db.refresh(shop)
    assert shop.server_id == src
    # The new server's copy goes; the old database and apps start again.
    new_jobs = [j for j in iter(lambda: _claim(client, dst_agent), None)]
    assert any(
        j["type"] == "db.remove" and j["payload"]["delete_data"] for j in new_jobs
    )
    old_jobs = [j for j in iter(lambda: _claim(client, src_agent), None)]
    types = [(j["type"], j["payload"].get("action")) for j in old_jobs]
    assert ("db.control", "start") in types and ("move.apps", "start") in types
    assert moving.active_for(db, src) is None


def test_what_stops_a_move(client, admin_headers, db: Session):
    app, instance, src, src_agent, dst, dst_agent = _setup(client, admin_headers, db)
    _agent(db, dst, "1.1.10")
    refused = client.post(
        f"{SERVERS}/{src}/move", json={"target_server_id": dst}, headers=admin_headers
    )
    assert refused.status_code == 409 and "1.1.14" in refused.json()["detail"]

    _agent(db, dst, "1.1.14")
    target = db.get(Server, dst)
    target.arch = "aarch64"
    db.commit()
    refused = client.post(
        f"{SERVERS}/{src}/move", json={"target_server_id": dst}, headers=admin_headers
    )
    assert refused.status_code == 409 and "PostgreSQL" in refused.json()["detail"]

    target.arch = "x86_64"
    db.commit()
    bad = client.post(
        f"{SERVERS}/{src}/move",
        json={"target_server_id": dst, "forward_to": "127.0.0.1"},
        headers=admin_headers,
    )
    assert bad.status_code == 422


def test_preparing_can_be_canceled(client, admin_headers, db: Session):
    app, instance, src, src_agent, dst, dst_agent = _setup(client, admin_headers, db)
    client.post(
        f"{SERVERS}/{src}/move", json={"target_server_id": dst}, headers=admin_headers
    )
    # An app can't be moved on its own meanwhile.
    other = client.post(
        f"{APPS}/{app['id']}/move", json={"server_id": dst}, headers=admin_headers
    )
    assert other.status_code == 409
    canceled = client.post(f"{SERVERS}/{src}/move/cancel", headers=admin_headers)
    assert canceled.json()["status"] == "canceled"
    assert "acme_to" not in domains.desired_sites(db, src)[0]
    assert domains.desired_sites(db, dst) == []


def test_the_move_finishes_once_dns_moved_and_nobody_comes(
    client, admin_headers, db: Session, _dns
):
    _, _, src, _, dst, _ = _setup(client, admin_headers, db)
    move = ServerMove(
        id="a" * 32, source_server_id=src, target_server_id=dst,
        status="forwarding", step="dns", created_by="t",
        state={
            "actor": "system", "forward_to": NEW_IP, "trusted": [OLD_IP],
            "apps": [], "databases": [],
            "domains": [{"id": "d" * 32, "host": "shop.example.com"}],
            "forwarding_since": (datetime.now(UTC) - timedelta(hours=30)).isoformat(),
        },
    )  # fmt: skip
    db.add(move)
    db.commit()
    moving.advance_all(db)  # DNS still points at the old server
    db.refresh(move)
    assert move.status == "forwarding"
    assert move.state["dns"] == {"shop.example.com": "old"}

    _dns["default"] = [NEW_IP]
    move.state = {**move.state, "dns_checked": None}
    db.commit()
    moving.advance_all(db)
    db.refresh(move)
    assert move.status == "done"


def test_the_address_the_old_server_forwards_to(db: Session):
    natted = Server(name="aws", ip_addresses=["172.31.5.9"], public_ip="52.1.2.3")
    assert moving.forward_address(natted) == "52.1.2.3"
    direct = Server(name="vps", ip_addresses=["10.0.0.2", "95.217.1.2"])
    assert moving.forward_address(direct) == "95.217.1.2"
    v6 = Server(name="v6", ip_addresses=["10.0.0.2", "2a01:4f8:c17::1"])
    assert moving.forward_address(v6) == "2a01:4f8:c17::1"
    lan = Server(name="lan", ip_addresses=["192.168.1.20"])
    assert moving.forward_address(lan) == "192.168.1.20"


def test_heartbeat_records_the_public_address(client, admin_headers, db: Session):
    server_id, agent = enrolled_agent(client, admin_headers)
    facts = {"facts": {"hostname": "web-1", "agent_version": "1.1.11"}}
    client.post(
        "/agent/v1/heartbeat",
        json=facts,
        headers={**agent, "X-Forwarded-For": "52.1.2.3"},
    )
    assert db.get(Server, server_id).public_ip == "52.1.2.3"
    client.post(
        "/agent/v1/heartbeat",
        json=facts,
        headers={**agent, "X-Forwarded-For": "10.1.2.3"},
    )
    server = db.get(Server, server_id)
    db.refresh(server)
    assert server.public_ip == "52.1.2.3"  # a private one isn't public


def test_apps_built_there_get_their_code_from_the_old_server(
    client, admin_headers, db: Session
):
    """A systemd app is built on the new server at the switch: its code at
    the live commit comes from the old server, not the repository."""
    app, instance, src, src_agent, dst, dst_agent = _setup(client, admin_headers, db)
    row = db.get(Application, app["id"])
    row.runtime = "systemd"
    db.get(Deployment, row.current_deployment_id).image_ref = None
    db.commit()
    started = client.post(
        f"{SERVERS}/{src}/move", json={"target_server_id": dst}, headers=admin_headers
    )
    assert started.status_code == 202, started.text

    def upload(job):
        client.put(
            f"/agent/v1/jobs/{job['id']}/artifact", content=b"x", headers=src_agent
        )
        complete(client, src_agent, job["id"])

    complete(client, src_agent, _claim(client, src_agent)["id"])  # proxy
    complete(client, dst_agent, _claim(client, dst_agent)["id"])  # proxy
    job = _claim(client, src_agent)
    assert job["type"] == "move.pack"
    assert job["payload"] == {
        "kind": "source", "name": None, "app": "shop", "runtime": "systemd",
        "image": None, "commit": "c" * 40, "restart": True,
    }  # fmt: skip
    upload(job)
    job = _claim(client, dst_agent)
    assert job["type"] == "move.unpack" and job["payload"]["kind"] == "source"
    assert job["payload"]["commit"] == "c" * 40
    complete(client, dst_agent, job["id"], result={"commit": "c" * 40})
    job = _claim(client, dst_agent)
    assert job["type"] == "proxy.status"
    finish(
        client, dst_agent, job["id"],
        output={"running": True,
                "certificates": [{"host": "shop.example.com", "ok": True}]},
    )  # fmt: skip
    assert _move(client, admin_headers, src)["status"] == "switching"

    complete(client, src_agent, _claim(client, src_agent)["id"])  # stop
    upload(_claim(client, src_agent))  # the database
    complete(client, dst_agent, _claim(client, dst_agent)["id"])
    job = _claim(client, dst_agent)
    assert job["type"] == "db.create"
    finish(client, dst_agent, job["id"])

    # Released at the very commit the new server now has.
    job = _claim(client, dst_agent)
    assert job["type"] == "app.deploy" and job["payload"]["runtime"] == "systemd"
    assert job["payload"]["source"]["type"] == "git"
    assert job["payload"]["source"]["ref"] == "c" * 40
    client.post(
        f"/agent/v1/jobs/{job['id']}/complete",
        json={
            "status": "failed",
            "output": "==> Fetching\nnoise\n==> Container logs:\n"
            "Error: connect ECONNREFUSED 95.217.10.10:5432\n==> Stopped",
            "error": "Couldn't fetch c (see above: ...)",
        },
        headers=dst_agent,
    )
    move = _move(client, admin_headers, src)
    assert move["status"] == "failed" and "Couldn't fetch" in move["error"]
    assert "see above" not in move["error"]
    # Why the repository couldn't be reached, when VPSPilot can tell.
    assert "isn't linked to VPSPilot's GitHub App" in move["error"]
    # What the app printed, and where its full log is.
    failure = move["failure"]
    assert failure["app"] == "shop" and failure["deployment_id"]
    assert failure["output"] == ["Error: connect ECONNREFUSED 95.217.10.10:5432"]
