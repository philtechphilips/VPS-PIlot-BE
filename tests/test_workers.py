"""Workers: long-running processes beside a Docker app (queue workers, the
scheduler...), run from the same image on every deploy."""

import pytest
from sqlalchemy.orm import Session
from vpspilot_agent import deploy
from vpspilot_agent.errors import Rejected

from app.agent_version import AGENT_VERSION
from app.jobs.models import Job
from tests.test_apps import APPS, git_app
from tests.test_jobs import claim
from tests.test_runtimes import _agent
from tests.test_servers import enrolled_agent

QUEUE = {"name": "queue", "command": "php artisan queue:work --tries=3"}
SCHEDULER = {"name": "scheduler", "command": "php artisan schedule:work"}


def laravel_app(client, headers, db: Session, version=AGENT_VERSION, **extra):
    server_id, agent = enrolled_agent(client, headers)
    _agent(db, server_id, version)
    body = git_app(server_id, workers=[QUEUE, SCHEDULER], **extra)
    return client.post(APPS, json=body, headers=headers), agent


def test_workers_go_out_with_every_deploy(client, admin_headers, db: Session):
    created, agent = laravel_app(client, admin_headers, db)
    assert created.status_code == 201, created.text
    assert created.json()["workers"] == [QUEUE, SCHEDULER]
    job = claim(client, agent)
    assert job["type"] == "app.deploy"
    assert job["payload"]["workers"] == [QUEUE, SCHEDULER]

    app_id = created.json()["id"]
    edited = client.patch(
        f"{APPS}/{app_id}", json={"workers": [SCHEDULER]}, headers=admin_headers
    )
    assert edited.status_code == 200 and edited.json()["workers"] == [SCHEDULER]


def test_worker_rules(client, admin_headers, db: Session):
    server_id, _ = enrolled_agent(client, admin_headers)
    _agent(db, server_id, AGENT_VERSION)
    twice = git_app(server_id, workers=[QUEUE, {**SCHEDULER, "name": "queue"}])
    assert client.post(APPS, json=twice, headers=admin_headers).status_code == 422
    bad = git_app(server_id, workers=[{"name": "Queue Worker", "command": "x"}])
    assert client.post(APPS, json=bad, headers=admin_headers).status_code == 422
    native = git_app(server_id, runtime="systemd", workers=[QUEUE])
    res = client.post(APPS, json=native, headers=admin_headers)
    assert res.status_code == 422 and "Docker runtime" in res.json()["detail"]


def test_workers_need_a_recent_agent(client, admin_headers, db: Session):
    created, _ = laravel_app(client, admin_headers, db, version="1.1.9")
    assert created.status_code == 409 and "1.1.10" in created.json()["detail"]


def test_reading_a_workers_logs(client, admin_headers, db: Session):
    created, _ = laravel_app(client, admin_headers, db, deploy=False)
    app_id = created.json()["id"]
    res = client.post(
        f"{APPS}/{app_id}/logs", json={"worker": "queue"}, headers=admin_headers
    )
    assert res.status_code == 202
    assert db.get(Job, res.json()["job_id"]).payload["worker"] == "queue"
    missing = client.post(
        f"{APPS}/{app_id}/logs", json={"worker": "mailer"}, headers=admin_headers
    )
    assert missing.status_code == 404


# ---------------------------------------------------------------------------
# Agent
# ---------------------------------------------------------------------------


def spec(**extra):
    return {
        "app": "shop",
        "deployment_id": "a" * 32,
        "source": {"type": "image", "image": "nginx:1.27"},
        "container_port": 80,
        "host_port": 8080,
        "workers": [QUEUE, SCHEDULER],
        **extra,
    }


def test_agent_validates_workers():
    assert deploy.validate(spec())["workers"] == [QUEUE, SCHEDULER]
    for workers in (
        [{"name": "-x", "command": "true"}],
        [{"name": "q", "command": "a\nb"}],
        [QUEUE, QUEUE],
    ):
        with pytest.raises(Rejected):
            deploy.validate(spec(workers=workers))
    with pytest.raises(Rejected):
        deploy.validate(
            spec(runtime="systemd", source={"type": "release", "release": "b" * 32})
        )


def test_agent_replaces_workers_with_the_new_image(monkeypatch):
    calls = []

    def run(cmd, timeout=None, **_):
        calls.append(cmd)
        if cmd[:3] == ["docker", "ps", "-a"]:
            return 0, "vp-shop-worker-queue\nvp-shop-worker-old\n"
        if cmd[:2] == ["docker", "inspect"]:
            return 0, "true"
        return 0, ""

    monkeypatch.setattr(deploy, "_run", run)
    monkeypatch.setattr(deploy.time, "sleep", lambda _: None)
    said = []
    clean = deploy.validate(spec(data_path="/app/storage"))
    deploy._start_workers(
        clean, "img:2", "/env", lambda lv, m: said.append(m), deploy.Redactor([])
    )

    stop = next(c for c in calls if c[:2] == ["docker", "stop"])
    assert stop[-2:] == ["vp-shop-worker-queue", "vp-shop-worker-old"]
    started = [c for c in calls if c[:2] == ["docker", "run"]]
    assert [c[c.index("--name") + 1] for c in started] == [
        "vp-shop-worker-queue",
        "vp-shop-worker-scheduler",
    ]
    queue = started[0]
    assert queue[-4:] == ["img:2", "sh", "-c", QUEUE["command"]]
    assert "--restart" in queue and "vpspilot.worker=queue" in queue
    assert "--no-healthcheck" in queue
    assert ["-v", "vp-shop-data:/app/storage"] == queue[
        queue.index("-v") : queue.index("-v") + 2
    ]
    assert any("Started worker queue" in m for m in said)
