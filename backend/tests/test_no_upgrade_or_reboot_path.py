"""1.47 B-4: the plugin jobs can never update, upgrade, reboot or power off a firewall.

The privilege on the firewall ("System: Firmware") covers all of it, so the guarantee lives in OPNexus: (1) the code of the plugin jobs does not import or call
the functions that do those things, (2) no string anywhere names the other firmware actions, (3) every literal firmware path in the backend is on a fixed list,
(4) a whole job of every kind produces only requests from a fixed set."""
import ast
import re
from pathlib import Path

import httpx
import pytest

from tests.plugin_job_support import FakeFirewall, draft, fresh_caches, job, make_host, run_until_idle, start  # noqa: F401

APP = Path(__file__).resolve().parent.parent / "app"
PLUGIN_MODULES = ["services/plugin_job_service.py", "services/plugin_job_steps.py", "services/plugin_job_log.py", "services/fleet_job_runner.py", "routers/plugin_jobs.py"]
FORBIDDEN_NAMES = {"update_firmware", "upgrade_firmware", "reboot_host", "check_firmware_updates", "snapshot_service", "rollback_firmware"}
FORBIDDEN_WORDS = re.compile(r"(?<![A-Za-z_])(poweroff|reinstall|syncPlugins|resyncPlugins)(?![A-Za-z_])")
ALLOWED_FIRMWARE_PATHS = {
    "/core/firmware/info", "/core/firmware/status", "/core/firmware/running", "/core/firmware/upgradestatus",   # reads
    "/core/firmware/check", "/core/firmware/update", "/core/firmware/upgrade",                                    # the Update Center, not the plugin jobs
}


def _tree(relative: str) -> ast.AST:
    return ast.parse((APP / relative).read_text(encoding="utf-8"))


def _strings(tree: ast.AST):
    """Every string constant that is not a docstring."""
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body and isinstance(node.body[0], ast.Expr) \
                and isinstance(node.body[0].value, ast.Constant) and isinstance(node.body[0].value.value, str):
            docstrings.add(id(node.body[0].value))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            yield node.value


@pytest.mark.parametrize("relative", PLUGIN_MODULES)
def test_the_plugin_modules_name_no_function_that_updates_or_restarts(relative):
    names = set()
    for node in ast.walk(_tree(relative)):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, (ast.ImportFrom, ast.Import)):
            names |= {alias.name.split(".")[-1] for alias in node.names}
    assert not (names & FORBIDDEN_NAMES), names & FORBIDDEN_NAMES


@pytest.mark.parametrize("relative", PLUGIN_MODULES)
def test_the_plugin_modules_do_not_reach_the_http_layer_themselves(relative):
    """The only write is `opnsense_client.plugin_action`: no module of the jobs builds a request of its own."""
    for text in _strings(_tree(relative)):
        assert not text.startswith("/core/") and "/api/core" not in text, text


def test_the_plugin_modules_call_only_these_write_functions_of_the_client():
    writers = set()
    for relative in PLUGIN_MODULES:
        for node in ast.walk(_tree(relative)):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in ("client", "opnsense_client"):
                writers.add(node.attr)
    reads = {"get_firmware_running", "get_firmware_update_progress", "get_firmware_info", "get_firmware_status", "get_vip_status", "INFO_READ_TIMEOUT", "PLUGIN_NAME", "PLUGIN_ACTIONS"}
    assert writers - reads == {"plugin_action"}, writers - reads


def test_no_string_in_the_backend_names_the_other_firmware_actions():
    found = []
    for path in APP.rglob("*.py"):
        for text in _strings(ast.parse(path.read_text(encoding="utf-8"))):
            if FORBIDDEN_WORDS.search(text):
                found.append((str(path.relative_to(APP)), text[:60]))
    assert found == []


def test_every_literal_firmware_path_in_the_backend_is_on_the_fixed_list():
    seen = set()
    for path in APP.rglob("*.py"):
        for text in _strings(ast.parse(path.read_text(encoding="utf-8"))):
            if text.startswith("/core/firmware/"):
                seen.add(re.sub(r"\{[^}]*\}", "{}", text))
    plugin_path = {"/core/firmware/{}/{}", "/core/firmware/"}      # the f-string of plugin_action: its parts, the action is checked against PLUGIN_ACTIONS
    assert seen - ALLOWED_FIRMWARE_PATHS <= plugin_path, seen - ALLOWED_FIRMWARE_PATHS


def test_the_client_builds_the_plugin_path_from_the_checked_action_only():
    assert {"install", "remove", "lock", "unlock"} == set(__import__("app.services.opnsense_client", fromlist=["x"]).PLUGIN_ACTIONS)


ALLOWED_GETS = {"vip", "running", "upgradestatus", "info", "status"}


@pytest.mark.parametrize("kind,start_installed,expect", [
    ("plugin_install", False, "install/os-x"), ("plugin_remove", True, "remove/os-x"), ("plugin_lock", True, "lock/os-x"), ("plugin_unlock", True, "unlock/os-x"),
])
@pytest.mark.asyncio
async def test_a_whole_job_produces_only_allowed_requests(client, respx_mock, kind, start_installed, expect):
    base = "https://198.51.100.21"
    fw = FakeFirewall(respx_mock, base, installed=["os-x"] if start_installed else [], available=[] if start_installed else ["os-x"],
                      locked=["os-x"] if kind == "plugin_unlock" else [])
    host = await make_host(client, "fw-a", base)
    created = await draft(client, kind, "os-x", [host])
    assert (await start(client, created["id"])).status_code == 200
    await run_until_idle()
    assert (await job(client, created["id"]))["status"] == "done"
    assert fw.writes == [expect]
    assert {path for method, path in fw.calls if method == "GET"} <= ALLOWED_GETS
    # nothing else reached the firewall at all
    seen = {(call.request.method, call.request.url.path) for call in respx_mock.calls if str(call.request.url).startswith(base)}
    for method, path in seen:
        assert path.startswith("/api/") and (method == "GET" or re.fullmatch(r"/api/core/firmware/(install|remove|lock|unlock)/os-x", path)), (method, path)
