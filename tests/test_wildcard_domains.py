"""Wildcard domains: *.example.com, a certificate per name on its first visit."""

import pytest
from sqlalchemy.orm import Session
from vpspilot_agent import proxy

from app.agent_version import AGENT_VERSION
from app.domains import service as domains
from app.domains import uptime
from app.domains.models import Domain
from app.servers.models import Server
from tests.test_domains import DOM, finish
from tests.test_domains import setup as setup_server
from tests.test_jobs import claim


def setup(client, headers, monkeypatch, db: Session, agent_version=AGENT_VERSION):
    server_id, agent, app = setup_server(client, headers, monkeypatch)
    db.get(Server, server_id).agent_version = agent_version
    db.commit()
    return server_id, agent, app


def _render(*sites):
    return proxy.render(proxy._sites({"sites": list(sites)}), None, "172.18.0.1")


def test_a_wildcard_fetches_certificates_on_demand_after_asking_the_app():
    text = _render(
        {"host": "app.example.com", "tls": "auto", "upstream": "vp-shop:3000"},
        {"host": "www.example.com", "tls": "auto", "redirect_to": "app.example.com"},
        {"host": "other.dev", "tls": "auto", "upstream": "vp-shop:3000"},
        {
            "host": "*.example.com",
            "tls": "auto",
            "upstream": "host:20012",
            "check": "/tls/allowed",
        },
    )
    assert "\ton_demand_tls {\n\t\task http://127.0.0.1:5555/\n\t}" in text
    ask = text.split("http://:5555 {", 1)[1].split("\n}\n", 1)[0]
    assert "\tbind 127.0.0.1" in ask
    # Names with a site of their own are always yes; one label under the
    # wildcard goes to the app; anything else is no.
    assert '`{query.domain} in ["app.example.com", "www.example.com"]`' in ask
    assert '\\\\.example\\\\.com$")`' in ask
    assert "\t\trewrite * /tls/allowed?domain={query.domain}" in ask
    assert "\t\treverse_proxy 172.18.0.1:20012 {" in ask
    assert "\t\t\theader_up Host {query.domain}" in ask
    assert ask.rstrip().endswith("\thandle {\n\t\trespond 404\n\t}")

    def block(host):
        return text.split(f"\n{host} {{\n", 1)[1].split("\n}\n", 1)[0]

    on_demand = "\ttls {\n\t\ton_demand\n\t}"
    # The wildcard, and the names it covers (Caddy gives those no
    # certificate of their own once a wildcard site covers them).
    assert on_demand in block(r"*.example.com")
    assert on_demand in block("app.example.com")
    assert on_demand in block("www.example.com")
    assert "on_demand" not in block("other.dev")


def test_a_wildcard_without_a_check_path_allows_any_name_under_it():
    text = _render({"host": "*.example.com", "tls": "auto", "upstream": "vp-shop:3000"})
    assert "\t\trespond 200" in text.split("http://:5555 {", 1)[1]


def test_no_on_demand_setup_without_an_automatic_https_wildcard():
    plain = _render({"host": "app.example.com", "tls": "auto", "upstream": "vp-a:1"})
    internal = _render(
        {"host": "*.example.com", "tls": "internal", "upstream": "vp-a:1"}
    )
    for text in (plain, internal):
        assert "on_demand" not in text and ":5555" not in text
    assert "\n*.example.com {\n\ttls internal\n" in internal
    off = _render({"host": "*.example.com", "tls": "off", "upstream": "vp-a:1"})
    assert "\nhttp://*.example.com {\n" in off and "on_demand" not in off


@pytest.mark.parametrize(
    "site",
    [
        {"host": "*.com"},
        {"host": "*.*.example.com"},
        {"host": "a.*.example.com"},
        {"host": "app.example.com", "check": "/tls/allowed"},
        {"host": "*.example.com", "check": "tls/allowed"},
        {"host": "*.example.com", "check": "/tls?domain=x"},
        {"host": "*.example.com", "check": "/a b"},
    ],
)
def test_bad_wildcards_are_refused(site):
    with pytest.raises(proxy.Rejected):
        proxy._sites({"sites": [{"tls": "auto", "upstream": "vp-shop:3000", **site}]})


def test_a_wildcard_cannot_redirect():
    with pytest.raises(proxy.Rejected):
        proxy._sites(
            {"sites": [{"host": "*.example.com", "tls": "auto", "redirect_to": "a.b"}]}
        )


def test_adding_a_wildcard_with_a_check_path(
    client, admin_headers, monkeypatch, db: Session
):
    server_id, agent, app = setup(client, admin_headers, monkeypatch, db)
    client.post(
        DOM,
        json={"hostname": "app.example.com", "application_id": app["id"]},
        headers=admin_headers,
    )
    claim(client, agent)
    r = client.post(
        DOM,
        json={
            "hostname": "*.Example.com",
            "application_id": app["id"],
            "check_path": "/tls/allowed",
        },
        headers=admin_headers,
    )
    assert r.status_code == 201, r.text
    [wildcard] = r.json()
    assert wildcard["hostname"] == "*.example.com" and wildcard["wildcard"]
    assert wildcard["check_path"] == "/tls/allowed"
    # DNS is checked through a made-up name, which only a wildcard record has.
    assert wildcard["dns_addresses"] == ["203.0.113.7"]
    assert wildcard["uptime"] is None
    job = claim(client, agent)
    sites = [{k: v for k, v in s.items() if v is not None}
             for s in job["payload"]["sites"]]  # fmt: skip
    assert {"host": "*.example.com", "tls": "auto", "upstream": "vp-shop:3000",
            "check": "/tls/allowed"} in sites  # fmt: skip
    finish(client, agent, job["id"])

    # Wildcards list last, so an app's first domain is one you can open.
    listed = client.get(DOM, headers=admin_headers).json()
    assert [d["hostname"] for d in listed] == ["app.example.com", "*.example.com"]

    # Not an address to probe: no uptime checks, no certificate to read.
    assert [d.hostname for d, _ in uptime.watched(db)] == ["app.example.com"]
    status = domains.queue_status(db, server_id)
    assert status is not None and status.payload["hosts"] == ["app.example.com"]
    assert claim(client, agent)["type"] == "proxy.status"

    # The check path can be changed or dropped.
    cleared = client.patch(
        f"{DOM}/{wildcard['id']}", json={"check_path": ""}, headers=admin_headers
    )
    assert cleared.status_code == 200 and cleared.json()["check_path"] is None
    assert (
        next(
            s for s in claim(client, agent)["payload"]["sites"] if s["host"][0] == "*"
        ).get("check")
        is None
    )
    again = client.patch(
        f"{DOM}/{wildcard['id']}",
        json={"check_path": "/schools/known"},
        headers=admin_headers,
    )
    assert again.json()["check_path"] == "/schools/known"
    assert again.json()["tls_mode"] == "auto"


def test_wildcard_validation(client, admin_headers, monkeypatch, db: Session):
    _, _, app = setup(client, admin_headers, monkeypatch, db)
    for body, why in (
        ({"hostname": "*.com"}, "Enter a wildcard"),
        ({"hostname": "*.example.com", "redirect_www": True}, "covers www"),
        ({"hostname": "*.example.com", "check_path": "tls"}, "Enter a path"),
        ({"hostname": "shop.example.com", "check_path": "/tls"}, "Only a wildcard"),
    ):
        r = client.post(
            DOM, json={"application_id": app["id"], **body}, headers=admin_headers
        )
        assert r.status_code == 422 and why in r.text, body


def test_refreshing_does_not_ask_for_a_wildcard_certificate(
    client, admin_headers, monkeypatch, db: Session
):
    _, agent, app = setup(client, admin_headers, monkeypatch, db)
    client.post(
        DOM,
        json={"hostname": "*.example.com", "application_id": app["id"]},
        headers=admin_headers,
    )
    finish(client, agent, claim(client, agent)["id"])
    # DNS was just checked and there is no certificate to read: nothing to do.
    assert domains.refresh_due(db) == 0
    assert claim(client, agent) is None
    assert db.query(Domain).one().dns_checked_at is not None


def test_an_old_agent_is_not_sent_a_wildcard(
    client, admin_headers, monkeypatch, db: Session
):
    _, agent, app = setup(client, admin_headers, monkeypatch, db, "1.1.7")
    r = client.post(
        DOM,
        json={"hostname": "*.example.com", "application_id": app["id"]},
        headers=admin_headers,
    )
    assert r.status_code == 409 and "Upgrade the agent" in r.text
    assert claim(client, agent) is None
