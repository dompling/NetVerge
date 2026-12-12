"""Only for a disposable hosted runner. No provisioned identity, helper or live core."""
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import shutil
import subprocess as sp
import sys
import tempfile


def require(ok, why):
    if not ok:
        raise SystemExit(why)


def output(*args):
    return sp.check_output(args, text=True).strip()


def run(*args):
    sp.run(args, check=True)


tmp = Path(os.environ["RUNNER_TEMP"]).resolve()
target = os.environ["TARGET"]
qa = os.environ["QA_ID"]
home = Path(pwd.getpwuid(os.getuid()).pw_dir)
require(os.environ["HOST_KIND"] == "github-hosted" and os.getuid() != 0, "host not disposable")
require(os.environ["RUNNER_OS"] == "macOS" and target == "aarch64-apple-darwin", "target mismatch")
require(Path.home().resolve() == home.resolve() and not home.is_symlink(), "unexpected home")
require(re.fullmatch(r"org\.netverge\.ci\.start\.r[0-9]+\.a[0-9]+", qa), "unexpected QA id")
require(not any(k.startswith(("APPLE_", "TAURI_SIGNING_", "CSC_", "AC_PASSWORD")) for k in os.environ),
        "unexpected signing environment")
root = Path("target") / target / "release"
bundle = root / "bundle/macos/Clash Verge.app"
sidecars = ("verge-mihomo", "verge-mihomo-alpha")
client = "clash-verge"
sandbox = {"com.apple.security.app-sandbox": True, "com.apple.security.network.server": True}
child = {"com.apple.security.app-sandbox": True, "com.apple.security.inherit": True}


def prepare():
    # The ordinary macOS build uses the unmodified Rust main, release location
    # guard, Tauri frontend and singleton listener. No scripts/prebuild downloads
    # of network cores or privileged service binaries are needed for UI startup.
    side = Path("src-tauri/sidecar")
    res = Path("src-tauri/resources")
    for d in (side, res):
        d.mkdir(exist_ok=True)
        require(not d.is_symlink() and not list(d.iterdir()), "unexpected inputs")
    (tmp / "inert.c").write_text("int main(void) { return 78; }\n")
    run("xcrun", "clang", "-arch", "arm64", tmp / "inert.c", "-o", tmp / "inert")
    for name in sidecars:
        shutil.copy2(tmp / "inert", side / (name + "-" + target))
    (res / "offline.txt").write_text("Window launch only. No network service resources.\n")
    conf = {
        "identifier": qa,
        "bundle": {"createUpdaterArtifacts": False, "macOS": {
            "infoPlist": None, "signingIdentity": None, "entitlements": None}},
        "plugins": {"deep-link": {"desktop": []}, "updater": {"endpoints": []}},
        "app": {"security": {"csp": "connect-src 'self' ipc: http://ipc.localhost; "
            "img-src 'self' data: blob: asset: http://asset.localhost; frame-src 'none'; form-action 'none'"}},
    }
    (tmp / "smoke.json").write_text(json.dumps(conf))
    print("PASS: disposable ID, update endpoints=0 URL schemes=0 inert sidecars=2 service binaries=0")


def check_bundle():
    meta = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())
    require(meta["CFBundleIdentifier"] == qa and meta["CFBundleExecutable"] == client, "unexpected app")
    require(not meta.get("CFBundleURLTypes"), "refusing to register URL handlers")
    bins = bundle / "Contents/MacOS"
    require({p.name for p in bins.iterdir()} == {client, *sidecars}, "unexpected executable set")
    require(not any(p.is_symlink() for p in bundle.rglob("*")), "unexpected bundle link")
    require(not any("clash-verge-service" in p.name for p in bundle.rglob("*")), "unexpected helper")
    for name in sidecars:
        run("cmp", "-s", tmp / "inert", bins / name)
    run("cmp", "-s", root / client, bins / client)
    require(output("lipo", "-archs", bins / client) == "arm64", "unexpected binary architecture")
    require("WebKit.framework/" in output("otool", "-L", bins / client), "WebKit missing")
    print(f"PASS: real Tauri app={bundle.name} arch=arm64 WebKit=true bytes={(bins / client).stat().st_size} "
          "main_matches_cargo=true inert_sidecars=2")


def seal(path, entitlements):
    # An ad hoc local seal is necessary to enforce App Sandbox. No keychain identity.
    ent = tmp / "local-entitlements.plist"
    ent.write_bytes(plistlib.dumps(entitlements))
    run("/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", "--options", "runtime",
        "--entitlements", ent, path)
    actual = sp.check_output(["/usr/bin/codesign", "-d", "--entitlements", ":-", path])
    require(plistlib.loads(actual) == entitlements, "unexpected entitlements")
    info = sp.check_output(["/usr/bin/codesign", "-d", "-vvv", path], stderr=sp.STDOUT, text=True)
    require("Signature=adhoc" in info and "Authority=" not in info, "not locally sealed")


def os_state():
    return (output("/usr/sbin/scutil", "--proxy"), output("/usr/sbin/scutil", "--dns"),
            sorted(output("/sbin/ifconfig", "-l").split()))


def absent(p):
    return not p.exists() and not p.is_symlink()


def pristine():
    for d in (Path("/Library/LaunchDaemons"), Path("/Library/PrivilegedHelperTools"), home / "Library/LaunchAgents"):
        if d.is_dir():
            require(not any("clashverge" in p.name.lower().replace("-", "") or qa in p.name for p in d.iterdir()),
                    "helper or login agent present")
    require(absent(home / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"),
            "non-sandboxed product state present")
    require(absent(Path(output("getconf", "DARWIN_USER_TEMP_DIR")) / "verge-mihomo.sock"), "sidecar socket present")


def launch():
    check_bundle()
    pristine()
    require(absent(home / "Library/Containers" / qa), "container collision")
    before = os_state()
    # The release guard resolves the actual login home using getpwuid, not $HOME.
    apps = home / "Applications"
    created = absent(apps)
    apps.mkdir(exist_ok=True)
    require(not apps.is_symlink() and apps.resolve() == apps and apps.stat().st_uid == os.getuid(),
            "unexpected Applications directory")
    try:
        with tempfile.TemporaryDirectory(prefix="NVSmoke-", dir=apps) as run_dir:
            app = Path(run_dir) / bundle.name
            shutil.copytree(bundle, app)
            for name in sidecars:
                seal(app / "Contents/MacOS" / name, child)
            seal(app, sandbox)
            run("/usr/bin/codesign", "--verify", "--strict", "--deep", app)
            print("PASS: ad hoc App Sandbox, outbound entitlement absent, server only for the singleton on 127.0.0.1",
                  flush=True)
            # The observer calls /usr/bin/open ONCE. No Apple events to control other apps.
            run(tmp / "watch", app, qa, client)
    finally:
        if created and apps.is_dir() and not list(apps.iterdir()):
            apps.rmdir()
        pristine()
        require(os_state() == before, "network settings or interfaces changed")
        print("PASS: proxy/DNS/interfaces unchanged, no helper/login agent, no core socket or unsandboxed state")
    require(absent(Path(run_dir)), "temporary application directory remained")
    print("PASS: disposable launch copy removed; private sandbox belongs to the ephemeral runner")


{"prepare": prepare, "bundle": check_bundle, "launch": launch}[sys.argv[1]]()
