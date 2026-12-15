"""The scaffold of 1.44 Phase 2 (P2-00): the routers of the packages that are not built yet (empty), the sections of the route table and the mount points.

Nothing in an empty router may have a function yet. When a package brings its first route, its router leaves ``EMPTY`` and ``PATHS`` (and the
package says so in its commit): P2-06 did that for ``network_batch`` and P2-11 for ``addresses``, which stay in ``MOUNTED``."""
import re
from pathlib import Path

import pytest

from app import main
from app.route_permissions import ROUTES
from app.routers import addresses, dhcp, dhcp_migration, dns, network_batch, network_csv

APP = Path(main.__file__).parent
EMPTY: dict = {}                    # P2-19: the CSV router has its routes (tests/test_network_csv.py); no router is empty any more
MOUNTED = {**EMPTY, "network_csv": network_csv, "dhcp_migration": dhcp_migration, "network_batch": network_batch, "addresses": addresses}          # P2-06: the batch router has its two routes (tests/test_network_batch.py); P2-11: the address overview (tests/test_address_index.py); P2-13: the migration report (tests/test_dhcp_migration.py)
PATHS = {"dhcp_migration": "/api/hosts/00000000-0000-4000-8000-000000000001/dhcp/migration/report"}


@pytest.mark.parametrize("name", sorted(EMPTY))
def test_the_empty_routers_have_no_route(name):
    assert EMPTY[name].router.routes == []


@pytest.mark.parametrize("name", sorted(MOUNTED))
def test_the_empty_routers_are_mounted_in_main(name):
    source = (APP / "main.py").read_text()
    assert f"from app.routers import {name} as {name}_router" in source
    assert f"app.include_router({name}_router.router, prefix=\"/api\")" in source


@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(PATHS))
async def test_a_path_of_an_empty_router_is_not_found_and_not_a_server_error(client, name):
    """The shape of an answer for something that does not exist yet: 404 (the same as for any unknown path), for a signed-in administrator."""
    for method in ("GET", "POST"):
        response = await client.request(method, PATHS[name])
        assert response.status_code == 404, (name, method, response.status_code)


@pytest.mark.asyncio
async def test_the_empty_routers_are_not_open_to_anyone(anon_client):
    for path in PATHS.values():
        assert (await anon_client.get(path)).status_code in (401, 404)


def test_the_route_table_has_the_new_sections_and_no_row_in_them():
    text = (APP / "route_permissions.py").read_text()
    for section in ("addresses", "dhcp-migration", "network-batch", "network-csv"):
        match = re.search(rf"# ── {re.escape(section)}\n((?:    #.*\n)*)", text)
        assert match, section
    # no row points into a section that belongs to a package that is not built yet
    paths = [p for _, p, _, _ in ROUTES]
    assert not [p for p in paths if "/network/csv" in p]
    assert sorted(p for p in paths if "/csv/" in p) == sorted(f"/api/hosts/{{host_id}}/csv/{k}" for k in ("dns_host", "kea_reservation", "dhcp_host", "isc_staticmap", "{kind}/parse"))          # P2-19
    assert sorted(p for p in paths if "/dhcp/migration" in p) == ["/api/hosts/{host_id}/dhcp/migration", "/api/hosts/{host_id}/dhcp/migration/batch", "/api/hosts/{host_id}/dhcp/migration/isc-state"]          # P2-13: the report; P2-20: the rows of the batch (reads only); 1.45 H5 e: the state of ISC (reads only)
    assert sorted(p for p in paths if "/network/batch" in p) == ["/api/hosts/{host_id}/network/batches", "/api/hosts/{host_id}/network/batches/preview", "/api/hosts/{host_id}/network/batches/{batch_id}/apply"]          # 1.45 K2: the apply of a saved batch


def test_the_route_table_marks_the_place_of_each_package_in_dhcp_and_dns():
    text = (APP / "route_permissions.py").read_text()
    for marker in ("P2-01", "P2-04", "P2-07", "P2-08", "P2-09", "P2-10", "P2-13"):
        dhcp_section = text.split("# ── dhcp\n", 1)[1].split("# ── dhcp-migration", 1)[0]
        assert f"    # {marker}\n" in dhcp_section, marker
    dns_section = text.split("# ── dns\n", 1)[1].split("# ── gateways", 1)[0]
    for marker in ("P2-01", "P2-12"):
        assert f"    # {marker}\n" in dns_section, marker


def test_the_router_files_of_dhcp_and_dns_have_one_section_per_package():
    for module, markers in ((dhcp, ("P2-01", "P2-04", "P2-07", "P2-08", "P2-09", "P2-10", "P2-13")), (dns, ("P2-01", "P2-12"))):
        source = Path(module.__file__).read_text()
        for marker in markers:
            assert re.search(rf"^# ── {marker} ", source, re.M), (module.__name__, marker)
