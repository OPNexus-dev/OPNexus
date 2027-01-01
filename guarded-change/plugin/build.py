#!/usr/bin/env python3
"""Build os-guarded-change-alpha-<version>.pkg.

The package is created with FreeBSD's own `pkg create` on an OPNsense/FreeBSD 15 build machine reached by SSH
(lab: test-fw-3, the tested target itself; `--ssh` takes a wrapper command). Output: dist/<name>.pkg + .sha256.

  build.py --ssh "/path/to/fw3-wrapper"
"""
import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "src")
NAME = "os-guarded-change-alpha"
VERSION = re.search(r'PLUGIN_VERSION = "([^"]+)"', open(os.path.join(SRC, "opnsense/scripts/guardedchange/gc_common.py")).read()).group(1)
EXEC = re.compile(r"(\.py$|/rc\.syshook\.d/)")


def manifest():
    scripts = {k: open(os.path.join(HERE, "pkg", k)).read() for k in ("pre-install", "post-install", "pre-deinstall", "post-deinstall")}
    return {
        "name": NAME, "version": VERSION, "origin": f"opnexus/{NAME}",
        "comment": "Guarded Change alpha: firewall changes that only stay if tests pass, with automatic rollback (OPNexus)",
        "desc": "Guarded Change for OPNsense 26.7.10 / 26.7.10p2 / 26.7.11p3 (tested versions): a change only stays if tests from a "
                "client's point of view pass, otherwise the firewall rolls it back on its own. Used through OPNexus. "
                "Beta, not for production firewalls.",
        "maintainer": "opnexus-lab@invalid", "www": "https://opnexus.dev/", "prefix": "/usr/local",
        "abi": "FreeBSD:15:amd64", "arch": "freebsd:15:x86:64", "licenselogic": "single", "licenses": ["AGPL-3.0-only"],
        "categories": ["sysutils"],
        "deps": {"python313": {"origin": "lang/python313", "version": "3.13.18"},
                 "php85": {"origin": "lang/php85", "version": "8.5.13"}},
        "annotations": {"product_abi": "26.7", "tested_opnsense": "26.7.10, 26.7.10p2, 26.7.11p3", "alpha": "yes"},
        "scripts": scripts,
    }


def stage():
    files, buf = [], io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for root, _, names in os.walk(SRC):
            for n in sorted(names):
                if n.endswith(".pyc") or "__pycache__" in root:
                    continue
                full = os.path.join(root, n)
                rel = os.path.relpath(full, SRC)
                mode = 0o755 if EXEC.search("/" + rel) else 0o644
                ti = tf.gettarinfo(full, arcname="usr/local/" + rel)
                ti.mode, ti.uid, ti.gid, ti.uname, ti.gname = mode, 0, 0, "root", "wheel"
                with open(full, "rb") as fh:
                    tf.addfile(ti, fh)
                files.append((rel, mode))
    plist = "\n".join(f"@({'root'},{'wheel'},{mode:04o}) {rel}" for rel, mode in sorted(files)) + "\n"
    return buf.getvalue(), plist


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ssh", required=True, help="command that runs `sh -s` style scripts on the build machine")
    a = ap.parse_args()
    tgz, plist = stage()
    man = json.dumps(manifest())
    remote = f"/tmp/gcbuild-{VERSION}"
    script = f"""set -e
rm -rf {remote}; mkdir -p {remote}/stage {remote}/out; cd {remote}
cat > stage.tgz.b64 <<'B64'
{__import__('base64').b64encode(tgz).decode()}
B64
b64decode -r stage.tgz.b64 > stage.tgz && tar -xzf stage.tgz -C stage
cat > manifest.json <<'MAN'
{man}
MAN
cat > plist <<'PL'
{plist}PL
pkg create -M manifest.json -p plist -r stage -o out >&2
cd out; for f in *.pkg; do echo "$f"; done
"""
    r = subprocess.run(a.ssh.split() + ["sh", "-s"], input=script, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"remote build failed:\n{r.stderr[-2000:]}")
    pkgname = r.stdout.strip().splitlines()[-1]
    os.makedirs(os.path.join(HERE, "dist"), exist_ok=True)
    out = os.path.join(HERE, "dist", pkgname)
    data = subprocess.run(a.ssh.split() + [f"cat {remote}/out/{pkgname}"], capture_output=True).stdout
    open(out, "wb").write(data)
    digest = hashlib.sha256(data).hexdigest()
    open(out + ".sha256", "w").write(f"{digest}  {pkgname}\n")
    subprocess.run(a.ssh.split() + [f"rm -rf {remote}"], capture_output=True)
    print(json.dumps({"package": out, "sha256": digest, "version": VERSION, "files": plist.count("\n")}))


if __name__ == "__main__":
    main()
