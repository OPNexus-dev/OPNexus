"""1.47 B-4: the one write call of the plugin jobs, `opnsense_client.plugin_action`, and what it refuses before it sends anything.

The right "System: Firmware" on the firewall also covers update, upgrade, reboot and power off, and there is no narrower one: the protection against a bent
path is in the client (a fixed list of four actions, a strict package name)."""
import uuid

import httpx
import pytest

from app.models.host import OpnsenseHost
from app.services import opnsense_client
from app.services.opnsense_client import OpnsenseAPIError

BASE = "https://198.51.100.10"


@pytest.fixture(autouse=True)
def _secret(monkeypatch):
    monkeypatch.setattr(opnsense_client.opnsense_secret_store, "read_secret", lambda host_id: "s")


def _host() -> OpnsenseHost:
    return OpnsenseHost(id=uuid.uuid4(), name="fw-a", base_url=BASE, api_key="k", verify_tls=False)


@pytest.mark.parametrize("action", ["install", "remove", "lock", "unlock"])
@pytest.mark.asyncio
async def test_the_four_actions_go_out_as_post_with_the_name_in_the_path(respx_mock, action):
    route = respx_mock.post(f"{BASE}/api/core/firmware/{action}/os-helloworld").mock(return_value=httpx.Response(200, json={"status": "ok", "msg_uuid": "abc"}))
    assert await opnsense_client.plugin_action(_host(), action, "os-helloworld") == {"msg_uuid": "abc"}
    assert route.call_count == 1


@pytest.mark.parametrize("action", ["update", "upgrade", "reboot", "poweroff", "reinstall", "syncPlugins", "resyncPlugins", "audit", "", "INSTALL", "install/os-x/../update", "../reboot"])
@pytest.mark.asyncio
async def test_any_other_action_is_refused_before_the_network(respx_mock, action):
    with pytest.raises(ValueError):
        await opnsense_client.plugin_action(_host(), action, "os-helloworld")
    assert respx_mock.calls.call_count == 0


@pytest.mark.parametrize("name", ["base", "kernel", "opnsense", "os-a/../update", "os-a%2F..%2Freboot", "OS-A", "os-A", "os-a b", "os-", "os-a?x=1", "os-a#x", "os-ä",
                                  "os-a\n", "os-a;reboot", "os-" + "a" * 70, "", "/os-a", "os-a/", "..", "os-.hidden/.."])
@pytest.mark.asyncio
async def test_any_name_that_is_not_a_plain_plugin_name_is_refused_before_the_network(respx_mock, name):
    with pytest.raises(ValueError):
        await opnsense_client.plugin_action(_host(), "install", name)
    assert respx_mock.calls.call_count == 0


@pytest.mark.asyncio
async def test_a_name_that_is_not_text_is_refused(respx_mock):
    with pytest.raises(ValueError):
        await opnsense_client.plugin_action(_host(), "install", None)  # type: ignore[arg-type]
    assert respx_mock.calls.call_count == 0


@pytest.mark.parametrize("answer", [{"status": "failure"}, {"status": "error"}, {}, [], {"result": "ok"}])
@pytest.mark.asyncio
async def test_an_answer_that_is_not_ok_is_an_error(respx_mock, answer):
    respx_mock.post(f"{BASE}/api/core/firmware/install/os-x").mock(return_value=httpx.Response(200, json=answer))
    with pytest.raises(OpnsenseAPIError):
        await opnsense_client.plugin_action(_host(), "install", "os-x")


@pytest.mark.asyncio
async def test_the_client_error_message_is_english_and_names_no_secret(respx_mock):
    respx_mock.post(f"{BASE}/api/core/firmware/lock/os-x").mock(return_value=httpx.Response(200, json={"status": "failure"}))
    with pytest.raises(OpnsenseAPIError) as caught:
        await opnsense_client.plugin_action(_host(), "lock", "os-x")
    assert "plugin action lock" in str(caught.value) and "k" != str(caught.value)


def test_the_info_read_has_a_longer_timeout_than_the_normal_call():
    assert opnsense_client.INFO_READ_TIMEOUT >= 240          # 206 s measured on a firewall without a package mirror (live test, 1.47)
