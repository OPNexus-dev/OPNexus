// The plugin package that is attached to an OPNexus release, and the one line that installs it on a firewall.
// The release step attaches exactly the file with this checksum (scripts/release_v2/github_release.py); a new plugin
// version means a new entry in guardedChangePackage.json.
import pkg from "@/lib/guardedChangePackage.json";

export const PLUGIN_PACKAGE = pkg;
export const PLUGIN_PACKAGE_URL = `https://github.com/OPNexus-dev/OPNexus/releases/download/${pkg.release}/os-guarded-change-alpha-${pkg.version}.pkg`;
// Root's shell on OPNsense is csh: nothing here may need more than "&&". "-f" makes the same line work for an update.
export const PLUGIN_INSTALL_COMMAND = `fetch -o /tmp/gc.pkg ${PLUGIN_PACKAGE_URL} && sha256 -c ${pkg.sha256} /tmp/gc.pkg && pkg add -f /tmp/gc.pkg`;
