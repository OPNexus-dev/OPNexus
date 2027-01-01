"""A stored API key and secret belong to the address they were saved for: a firewall that gets another address needs them typed again.
An address has one spelling, and the way to it (direct or through the management tunnel) is part of it."""
import asyncio
import base64
import datetime
import ipaddress
import json
import ssl
import tempfile
from types import SimpleNamespace

import httpx
import pytest
import pytest_asyncio
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.config import settings
from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.routers.hosts import _same_target
from app.services import opnsense_client, opnsense_secret_store, overlay_service, tls_pin_service
from app.services.firewall_url import check_base_url, validate_base_url

OLD = {"api_key": "old-key", "api_secret": "old-secret"}
NEW = {"api_key": "new-key", "api_secret": "new-secret"}


def _basic(creds: dict) -> str:
    return "Basic " + base64.b64encode(f"{creds['api_key']}:{creds['api_secret']}".encode()).decode()


def _cert(cn="OPNsense.localdomain", issuer=None, ca=False):
    """A certificate, self-signed or signed by ``issuer`` = (cert, key); returns (cert, key)."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer[0].subject if issuer else name).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
               .not_valid_after(now + datetime.timedelta(days=30)))
    if ca:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    return builder.sign(issuer[1] if issuer else key, hashes.SHA256()), key


def _pem(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


class _Firewall:
    """A local HTTPS server that keeps what it is sent."""

    def __init__(self):
        self.requests: list[str] = []
        self.url = ""

    @property
    def authorizations(self) -> set[str]:
        return {line.split(":", 1)[1].strip() for r in self.requests for line in r.split("\r\n") if line.lower().startswith("authorization:")}


@pytest_asyncio.fixture
async def firewall():
    servers = []

    async def start(cert, key) -> _Firewall:
        fw = _Firewall()
        with tempfile.NamedTemporaryFile("w", suffix=".pem") as cf, tempfile.NamedTemporaryFile("w", suffix=".pem") as kf:
            cf.write(_pem(cert)); cf.flush()
            kf.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()); kf.flush()
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cf.name, kf.name)

        async def handle(reader, writer):
            try:
                fw.requests.append((await reader.readuntil(b"\r\n\r\n")).decode())
                body = b'{"rows": []}'
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                await writer.drain()
            except Exception:  # a TLS check closes without sending a request
                pass
            finally:
                writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
        servers.append(server)
        fw.url = f"https://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        return fw

    yield start
    for server in servers:
        server.close()


async def _add(client, url, **extra) -> dict:
    resp = await client.post("/api/hosts", json={"name": "fw-move", "base_url": url, "verify_tls": False, **OLD, **extra})
    assert resp.status_code == 201, resp.text
    return resp.json()


async def _row(host_id) -> tuple:
    import uuid
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(host_id))
        return host.base_url, host.verify_tls, host.tls_ca_pem, host.api_key, opnsense_secret_store.read_secret(host.id)


def _refused(resp):
    assert resp.status_code == 422, resp.text
    assert resp.json()["detail"] == {"code": "SECRET_NEEDED_FOR_NEW_TARGET", "params": {"kind": "host"}}


# ── Without credentials ──────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("extra", [{}, {"verify_tls": False}, {"verify_tls": False, "clear_tls_pin": True}, {"enabled": False}])
async def test_another_address_without_credentials_is_refused_and_nothing_is_sent_there(client, firewall, extra):
    old, new = await firewall(*_cert()), await firewall(*_cert("somebody-else"))
    host = await _add(client, old.url)
    before = await _row(host["id"])
    resp = await client.patch(f"/api/hosts/{host['id']}", json={"base_url": new.url, **extra})
    _refused(resp)
    assert new.requests == []
    assert await _row(host["id"]) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("target", [
    "https://fw2.test", "https://fw1.test:8443", "http://fw1.test", "http://fw1.test:443", "https://fw1.test/other",
])
async def test_scheme_host_port_and_path_are_another_address(client, respx_mock, monkeypatch, target):
    monkeypatch.setattr(settings, "allow_insecure_firewall_urls", True)
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _add(client, "https://fw1.test")
    calls = len(respx_mock.calls)
    _refused(await client.patch(f"/api/hosts/{host['id']}", json={"base_url": target}))
    assert len(respx_mock.calls) == calls


@pytest.mark.asyncio
@pytest.mark.parametrize("same", ["https://fw1.test", "https://FW1.test/", "https://fw1.test:443", "HTTPS://fw1.test//"])
async def test_the_same_address_written_differently_needs_no_credentials(client, respx_mock, same):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _add(client, "https://fw1.test")
    resp = await client.patch(f"/api/hosts/{host['id']}", json={"base_url": same, "name": "fw-renamed"})
    assert resp.status_code == 200, resp.text
    assert (await _row(host["id"]))[3:] == (OLD["api_key"], OLD["api_secret"])


@pytest.mark.asyncio
@pytest.mark.parametrize("half", [{"api_key": "new-key"}, {"api_secret": "new-secret"}, {"api_key": "new-key", "api_secret": "   "}])
async def test_half_of_the_credentials_is_not_enough(client, firewall, half):
    old, new = await firewall(*_cert()), await firewall(*_cert("somebody-else"))
    host = await _add(client, old.url)
    before = await _row(host["id"])
    resp = await client.patch(f"/api/hosts/{host['id']}", json={"base_url": new.url, **half})
    assert resp.status_code == 422, resp.text
    assert "new-secret" not in resp.text and "new-key" not in resp.text
    assert new.requests == [] and await _row(host["id"]) == before


# ── With credentials ─────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_with_credentials_the_address_moves_and_only_the_new_ones_are_sent(client, firewall, caplog):
    old, new = await firewall(*_cert()), await firewall(*_cert("somebody-else"))
    host = await _add(client, old.url)
    resp = await client.patch(f"/api/hosts/{host['id']}", json={"base_url": new.url, **NEW})
    assert resp.status_code == 200, resp.text
    assert resp.json()["base_url"] == new.url and resp.json()["status"] == "online"
    assert new.authorizations == {_basic(NEW)}
    assert (await _row(host["id"]))[3:] == (NEW["api_key"], NEW["api_secret"])
    assert NEW["api_secret"] not in resp.text and NEW["api_secret"] not in caplog.text


# ── No certificate stands in for the credentials ─────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("extra", [{}, {"verify_tls": True}, {"verify_tls": False}, {"clear_tls_pin": True}])
async def test_a_pinned_firewall_under_a_new_address_needs_the_credentials_too(client, firewall, extra):
    cert, key = _cert()
    old, new = await firewall(cert, key), await firewall(cert, key)
    host = await _add(client, old.url, verify_tls=True, tls_ca_pem=_pem(cert))
    before = await _row(host["id"])
    _refused(await client.patch(f"/api/hosts/{host['id']}", json={"base_url": new.url, **extra}))
    assert new.requests == [] and await _row(host["id"]) == before
    moved = await client.patch(f"/api/hosts/{host['id']}", json={"base_url": new.url, **NEW})
    assert moved.status_code == 200 and moved.json()["status"] == "online" and moved.json()["tls_pinned"] is True
    assert new.authorizations == {_basic(NEW)}


class _Relay:
    """Passes bytes on to another server: shows that one's certificate without holding its key."""

    def __init__(self):
        self.upstream = ""
        self.connections = 0

    async def handle(self, reader, writer):
        self.connections += 1
        host, port = self.upstream.removeprefix("https://").split(":")
        up_reader, up_writer = await asyncio.open_connection(host, int(port))
        await _pipe(reader, writer, up_reader, up_writer)


async def _pipe(reader, writer, up_reader, up_writer):
    async def pump(source, sink):
        try:
            while data := await source.read(65536):
                sink.write(data)
                await sink.drain()
        except Exception:
            pass
        finally:
            sink.close()
    await asyncio.gather(pump(reader, up_writer), pump(up_reader, writer))


@pytest.mark.asyncio
@pytest.mark.parametrize("pinned", [True, False])
async def test_a_server_in_between_cannot_become_the_address(client, firewall, pinned):
    cert, key = _cert()
    real = await firewall(cert, key)
    relay = _Relay()
    relay.upstream = real.url
    server = await asyncio.start_server(relay.handle, "127.0.0.1", 0)
    try:
        url = f"https://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        host = await _add(client, real.url, **({"verify_tls": True, "tls_ca_pem": _pem(cert)} if pinned else {}))
        _refused(await client.patch(f"/api/hosts/{host['id']}", json={"base_url": url}))
        assert relay.connections == 0 and (await _row(host["id"]))[0] == real.url
    finally:
        server.close()


# ── One spelling of an address ───────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("typed,stored", [
    (" https://FW1.test:443/ ", "https://fw1.test"), ("https://fw1.test ", "https://fw1.test"), ("HTTPS://fw1.test//", "https://fw1.test"),
    ("https://fw1\u3002test", "https://fw1.test"), ("https://b\u00fccher.test:8443/x/", "https://xn--bcher-kva.test:8443/x"),
    ("https://[FD00::1]:443", "https://[fd00::1]"), ("https://fw1.test:8443?", "https://fw1.test:8443"),
])
async def test_an_address_is_stored_in_one_spelling(client, respx_mock, typed, stored):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _add(client, typed)
    assert host["base_url"] == stored
    resp = await client.patch(f"/api/hosts/{host['id']}", json={"base_url": typed, "name": "again"})
    assert resp.status_code == 200 and resp.json()["base_url"] == stored, resp.text


@pytest.mark.asyncio
async def test_an_address_stored_in_an_older_spelling_keeps_working(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _add(client, "https://fw1.test")
    await _store_address(host["id"], "https://FW1.test:443/")
    resp = await client.patch(f"/api/hosts/{host['id']}", json={"base_url": "https://fw1.test"})
    assert resp.status_code == 200 and resp.json()["base_url"] == "https://fw1.test", resp.text
    await _store_address(host["id"], "https://FW1.test:443/")
    again = await client.post("/api/hosts", json={"name": "twice", "base_url": "https://fw1.test", **OLD})
    assert again.status_code == 409 and again.json()["detail"]["code"] == "HOST_URL_EXISTS"


async def _store_address(host_id, address):
    import uuid
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, uuid.UUID(host_id))).base_url = address
        await db.commit()


@pytest_asyncio.fixture
async def overlay(firewall, monkeypatch):
    """A firewall behind the tunnel (reached through the hub's proxy) and another server on the same address outside it."""
    behind, outside = await firewall(*_cert()), await firewall(*_cert("outside"))
    through = []

    async def hub(reader, writer):
        through.append((await reader.readuntil(b"\r\n\r\n")).split(b"\r\n")[0])
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", int(behind.url.rsplit(":", 1)[1]))
        writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
        await _pipe(reader, writer, up_reader, up_writer)

    server = await asyncio.start_server(hub, "127.0.0.1", 0)
    monkeypatch.setattr(settings, "overlay_proxy_url", f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}")
    monkeypatch.setattr(overlay_service, "_active_network", ipaddress.ip_network("127.0.0.0/24"))
    yield behind, outside, outside.url.rsplit(":", 1)[1]
    server.close()


@pytest.mark.asyncio
async def test_another_spelling_of_a_tunnel_address_stays_in_the_tunnel(client, overlay):
    behind, outside, port = overlay
    host = await _add(client, f"https://127.0.0.1:{port}")
    resp = await client.patch(f"/api/hosts/{host['id']}", json={"base_url": f"https://127\u30020\u30020\u30021:{port}"})
    assert resp.status_code == 200 and resp.json()["status"] == "online", resp.text
    assert resp.json()["base_url"] == f"https://127.0.0.1:{port}"
    assert outside.requests == [] and behind.authorizations == {_basic(OLD)}


@pytest.mark.asyncio
async def test_a_change_of_the_way_into_the_tunnel_is_another_target(client, overlay):
    _, outside, port = overlay
    host = await _add(client, f"https://127.0.0.1:{port}")
    await _store_address(host["id"], f"https://127\u30020\u30020\u30021:{port}")      # stored before: goes direct
    outside.requests.clear()
    _refused(await client.patch(f"/api/hosts/{host['id']}", json={"base_url": f"https://127.0.0.1:{port}"}))


BASES = ["https://fw1.test", "https://10.99.0.5", "https://[fd00::1]", "https://b\u00fccher.test", "https://fw1.test:8443/x"]


def _variants(base):
    scheme, host = base.split("://")
    yield from (base + tail for tail in ("", "/", "//", " ", "/ ", "?", "#", "/?", ".", "%2e", "/.", "/..", "/a/..", ";x", ":443", ":0443", ":",
                                         "\\@other.test", "\\.other.test", "%40other.test", "\n", "\r\n.other.test"))
    yield from (" " + base, "\t" + base, base.upper(), base.replace("t", "T"))
    yield from (f"{scheme}://{h}" for h in (f"@{host}", f"a@{host}", f"{host}@other.test", f"other.test#@{host}", "\uff11\uff10.99.0.5", "10.99.5",
                                           "0xa.99.0.5", "010.99.0.5", "10\u300299\u30020\u30025", "\uff46w1.test", "fw1\u3002test", "fw1.te\u00adst",
                                           "[FD00:0:0::1]", "[fd00::1%25eth0]", "[::ffff:10.99.0.5]", "B\u00dcCHER.test", "xn--bcher-kva.test",
                                           "bu\u0308cher.test"))


def test_every_accepted_spelling_of_the_same_target_is_sent_the_same_way(monkeypatch):
    monkeypatch.setattr(overlay_service, "_active_network", ipaddress.ip_network("10.99.0.0/24"))
    monkeypatch.setattr(opnsense_client.opnsense_secret_store, "read_secret", lambda _id: "s")

    def wire(url):
        client = opnsense_client._client(SimpleNamespace(id="x", name="x", base_url=url, api_key="k", verify_tls=False, tls_ca_pem=None))
        request = client.build_request("GET", "/diagnostics/x")
        return (request.url.scheme, request.url.raw_host, request.url.port, request.url.raw_path, request.headers["host"], overlay_service.proxy_for(url))

    same = 0
    for base in map(validate_base_url, BASES):
        for variant in (v for b in (base,) for v in _variants(b)):
            try:
                address = validate_base_url(variant)
            except ValueError:
                continue
            assert validate_base_url(address) == address, variant
            assert address == address.strip() and check_base_url(address) is None, variant
            if _same_target(base, address):
                same += 1
                assert wire(address) == wire(base), (base, variant, address)
    assert same > 40


@pytest.mark.asyncio
async def test_a_failed_save_keeps_the_old_secret(client, firewall, monkeypatch):
    from sqlalchemy.ext.asyncio import AsyncSession
    old, new = await firewall(*_cert()), await firewall(*_cert("somebody-else"))
    host = await _add(client, old.url)
    before = await _row(host["id"])
    real = AsyncSession.commit

    async def failing(self):
        if any(isinstance(o, OpnsenseHost) for o in self.identity_map.values()):
            raise RuntimeError("database gone")
        await real(self)

    monkeypatch.setattr(AsyncSession, "commit", failing)
    with pytest.raises(Exception):
        await client.patch(f"/api/hosts/{host['id']}", json={"base_url": new.url, **NEW})
    monkeypatch.setattr(AsyncSession, "commit", real)
    assert await _row(host["id"]) == before


# ── Audit ────────────────────────────────────────────────────────────

async def _changes(client) -> list[dict]:
    items = (await client.get("/api/audit", params={"kind": "host"})).json()
    items = items["items"] if isinstance(items, dict) else items
    return [e for e in items if e["action"] == "connection_changed"]


@pytest.mark.asyncio
async def test_the_audit_names_old_and_new_and_holds_no_secret(client, firewall):
    cert, key = _cert()
    other, other_key = _cert("somebody-else")
    old, new = await firewall(cert, key), await firewall(other, other_key)
    host = await _add(client, old.url, verify_tls=True, tls_ca_pem=_pem(cert))
    resp = await client.patch(f"/api/hosts/{host['id']}", json={"base_url": new.url, "verify_tls": False, **NEW})
    assert resp.status_code == 200, resp.text
    [entry] = await _changes(client)
    fingerprint = tls_pin_service.parse_pem(_pem(cert))[0]["sha256"]
    assert entry["details"]["before_payload"] == {"base_url": old.url, "verify_tls": True, "tls_pin": fingerprint}
    assert entry["details"]["after_payload"] == {"base_url": new.url, "verify_tls": False, "tls_pin": None}
    assert entry["details"]["api_credentials_replaced"] is True
    text = json.dumps(entry)
    assert all(v not in text for v in (*OLD.values(), *NEW.values()))


@pytest.mark.asyncio
async def test_a_changed_certificate_check_is_in_the_audit_and_a_rename_is_not(client, firewall):
    old = await firewall(*_cert())
    host = await _add(client, old.url, verify_tls=True)
    assert (await client.patch(f"/api/hosts/{host['id']}", json={"name": "renamed", "base_url": old.url})).status_code == 200
    assert await _changes(client) == []
    assert (await client.patch(f"/api/hosts/{host['id']}", json={"verify_tls": False})).status_code == 200
    [entry] = await _changes(client)
    assert entry["details"]["before_payload"]["verify_tls"] is True and entry["details"]["after_payload"]["verify_tls"] is False
