#!/usr/bin/env python3
"""Self-contained verification harness for tunx CLI, Web Console, and sub server."""

from __future__ import annotations

import argparse
import glob
import http.cookiejar
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


def binary_name() -> str:
    return "tunx.exe" if os.name == "nt" else "tunx"


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def isolated_env(work: Path) -> dict[str, str]:
    home = work / "home"
    home.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["HOME"] = str(home)
    env["USERPROFILE"] = str(home)
    return env


def state_path(work: Path) -> Path:
    return work / "state.json"


def load_state(work: Path) -> dict:
    p = state_path(work)
    if not p.exists():
        raise SystemExit(f"Missing state file: {p}. Run 'launch' first.")
    return json.loads(p.read_text(encoding="utf-8"))


def save_state(work: Path, data: dict) -> None:
    state_path(work).write_text(json.dumps(data, indent=2), encoding="utf-8")


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        res = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            check=False,
        )
        return str(pid) in res.stdout and "No tasks" not in res.stdout
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def kill_pid(pid: int) -> None:
    if pid <= 0 or not pid_alive(pid):
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            capture_output=True,
            check=False,
        )
    else:
        import signal

        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            return
        for _ in range(20):
            if not pid_alive(pid):
                return
            time.sleep(0.1)
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def cmd_build(args: argparse.Namespace) -> None:
    work = Path(args.work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    out = work / binary_name()
    res = subprocess.run(
        [
            "go",
            "build",
            "-trimpath",
            "-ldflags=-s -w",
            "-o",
            str(out),
            "./cmd/tunx",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        print(res.stdout)
        print(res.stderr, file=sys.stderr)
        raise SystemExit(res.returncode)
    print(f"Built {out}")


def cmd_seed(args: argparse.Namespace) -> None:
    work = Path(args.work).resolve()
    base_dir = work / "home" / ".tunx"
    sub_id = "verify-sub"
    sub_dir = base_dir / "sub" / sub_id
    sub_dir.mkdir(parents=True, exist_ok=True)

    sub_port = args.sub_port or find_free_port()
    cfg = {
        "version": 1,
        "uuid": "11111111-1111-4111-8111-111111111111",
        "reality_sni": "apple.com",
        "protocols": {"vless_reality": 443},
        "subscription": {"enabled": True, "id": sub_id, "port": sub_port},
        "name_prefix": "verify",
    }
    (base_dir / "tunx.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    (base_dir / "subport.log").write_text(f"{sub_port}\n", encoding="utf-8")

    sample_uri = (
        "vless://11111111-1111-4111-8111-111111111111@198.51.100.10:443"
        "?encryption=none&flow=xtls-rprx-vision&security=reality&sni=apple.com"
        "&fp=chrome&pbk=testpubkey&sid=01234567&type=tcp#verify-vless-reality"
    )
    (base_dir / "jh.txt").write_text(
        f"=== Single Node Links ===\n{sample_uri}\n\n"
        f"=== Subscription Links ===\n"
        f"Sub URL: http://198.51.100.10:{sub_port}/{sub_id}/sub\n",
        encoding="utf-8",
    )
    (sub_dir / "sub").write_text("dmxlc3M6Ly90ZXN0\n", encoding="utf-8")
    (sub_dir / "clash.yaml").write_text("mixed-port: 7890\nproxies: []\n", encoding="utf-8")
    print(f"Seeded {base_dir} (sub_port={sub_port})")


def cmd_launch(args: argparse.Namespace) -> None:
    work = Path(args.work).resolve()
    bin_path = work / binary_name()
    if not bin_path.exists():
        raise SystemExit(f"Binary not found: {bin_path}. Run 'build' first.")

    port = args.port or find_free_port()
    listen = f"127.0.0.1:{port}"
    env = isolated_env(work)
    base_dir = work / "home" / ".tunx"
    base_dir.mkdir(parents=True, exist_ok=True)
    for old in glob.glob(str(base_dir / "ui-login-*.txt")):
        os.remove(old)

    log_file = work / "ui.log"
    lf = log_file.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [str(bin_path), "ui", "--listen", listen],
        env=env,
        stdout=lf,
        stderr=subprocess.STDOUT,
    )

    login_url = ""
    deadline = time.time() + 10.0
    while time.time() < deadline:
        if proc.poll() is not None:
            lf.close()
            raise SystemExit(f"tunx ui exited early:\n{log_file.read_text(encoding='utf-8')}")
        files = glob.glob(str(base_dir / "ui-login-*.txt"))
        if files:
            content = Path(files[0]).read_text(encoding="utf-8").strip()
            if content.startswith("http://"):
                login_url = content
                break
        time.sleep(0.1)

    if not login_url:
        kill_pid(proc.pid)
        raise SystemExit("Timed out waiting for ui-login-*.txt")

    parsed = urllib.parse.urlparse(login_url)
    token = urllib.parse.parse_qs(parsed.query).get("token", [""])[0]
    state = {
        "pid": proc.pid,
        "listen": listen,
        "port": port,
        "base_url": f"http://{listen}",
        "login_url": login_url,
        "token": token,
        "base_dir": str(base_dir),
        "extra_pids": [],
    }
    save_state(work, state)
    print(json.dumps(state, indent=2))


def make_opener() -> urllib.request.OpenerDirector:
    cj = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))


def cmd_doctor(args: argparse.Namespace) -> None:
    work = Path(args.work).resolve()
    st = load_state(work)
    if not pid_alive(st["pid"]):
        raise SystemExit(f"tunx ui PID {st['pid']} is not running")

    base_url = st["base_url"]
    # 1. Unauthenticated API must return 401
    try:
        urllib.request.urlopen(f"{base_url}/api/state", timeout=5)
        raise SystemExit("Expected 401 for unauthenticated /api/state, got 200")
    except urllib.error.HTTPError as exc:
        if exc.code != 401:
            raise SystemExit(f"Expected 401, got {exc.code}")

    # 2. Cookie login + /api/state
    opener = make_opener()
    with opener.open(st["login_url"], timeout=5) as resp:
        html = resp.read().decode("utf-8")
        if resp.status != 200 or "tunx Web Console" not in html:
            raise SystemExit(f"Unexpected login response: HTTP {resp.status}")

    with opener.open(f"{base_url}/api/state", timeout=5) as resp:
        body = json.loads(resp.read().decode("utf-8"))
        for key in ("services", "config", "links", "subs"):
            if key not in body:
                raise SystemExit(f"Missing key {key!r} in /api/state")

    print(f"Doctor OK: pid={st['pid']} url={base_url} base_dir={st['base_dir']}")


def cmd_drive_web_state(args: argparse.Namespace) -> None:
    work = Path(args.work).resolve()
    ev_dir = Path(args.evidence).resolve()
    ev_dir.mkdir(parents=True, exist_ok=True)
    st = load_state(work)

    opener = make_opener()
    with opener.open(st["login_url"], timeout=5) as resp:
        index_html = resp.read().decode("utf-8")
    (ev_dir / "index.html").write_text(index_html, encoding="utf-8")

    with opener.open(f"{st['base_url']}/api/state", timeout=5) as resp:
        state_json = json.loads(resp.read().decode("utf-8"))
    (ev_dir / "api-state.json").write_text(json.dumps(state_json, indent=2), encoding="utf-8")

    links = state_json.get("links") or []
    if not links:
        raise SystemExit("No links returned by /api/state (did you run 'seed'?)")

    qr_target = urllib.parse.quote(links[0]["uri"], safe="")
    with opener.open(f"{st['base_url']}/api/qr?text={qr_target}", timeout=5) as resp:
        ctype = resp.headers.get("Content-Type", "")
        svg = resp.read().decode("utf-8")
        if "image/svg+xml" not in ctype or "<svg" not in svg:
            raise SystemExit(f"Unexpected QR response: {ctype}")
    (ev_dir / "qr.svg").write_text(svg, encoding="utf-8")
    print(f"Web state evidence written to {ev_dir}")


def cmd_drive_cli_status(args: argparse.Namespace) -> None:
    work = Path(args.work).resolve()
    ev_dir = Path(args.evidence).resolve()
    ev_dir.mkdir(parents=True, exist_ok=True)
    bin_path = work / binary_name()
    env = isolated_env(work)

    records = []
    for subcmd in (["version"], ["status"]):
        res = subprocess.run(
            [str(bin_path), *subcmd],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        records.append(
            {
                "cmd": [str(bin_path), *subcmd],
                "returncode": res.returncode,
                "stdout": res.stdout,
                "stderr": res.stderr,
            }
        )
        if res.returncode != 0:
            raise SystemExit(f"CLI command {subcmd} failed with {res.returncode}: {res.stderr}")

    (ev_dir / "cli-status.json").write_text(json.dumps(records, indent=2), encoding="utf-8")
    print(f"CLI evidence written to {ev_dir}")


def cmd_drive_sub_server(args: argparse.Namespace) -> None:
    work = Path(args.work).resolve()
    ev_dir = Path(args.evidence).resolve()
    ev_dir.mkdir(parents=True, exist_ok=True)
    bin_path = work / binary_name()
    env = isolated_env(work)
    base_dir = work / "home" / ".tunx"
    sub_port = int((base_dir / "subport.log").read_text(encoding="utf-8").strip())

    proc = subprocess.Popen(
        [str(bin_path), "serve-sub"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        url_sub = f"http://127.0.0.1:{sub_port}/verify-sub/sub"
        deadline = time.time() + 5.0
        last_err = None
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(url_sub, timeout=2) as resp:
                    sub_body = resp.read().decode("utf-8")
                    nosniff = resp.headers.get("X-Content-Type-Options", "")
                    break
            except Exception as exc:  # noqa: BLE001
                last_err = exc
                time.sleep(0.1)
        else:
            raise SystemExit(f"serve-sub did not become ready: {last_err}")

        url_clash = f"http://127.0.0.1:{sub_port}/verify-sub/clash.yaml"
        with urllib.request.urlopen(url_clash, timeout=2) as resp:
            clash_body = resp.read().decode("utf-8")
            clash_nosniff = resp.headers.get("X-Content-Type-Options", "")

        dir_status = None
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{sub_port}/verify-sub/", timeout=2)
            dir_status = 200
        except urllib.error.HTTPError as exc:
            dir_status = exc.code

        evidence = {
            "sub_url": url_sub,
            "sub_body": sub_body,
            "x_content_type_options": nosniff,
            "clash_url": url_clash,
            "clash_body": clash_body,
            "clash_x_content_type_options": clash_nosniff,
            "dir_listing_status": dir_status,
        }
        if dir_status != 404 or nosniff != "nosniff" or clash_nosniff != "nosniff":
            raise SystemExit(f"Subscription security check failed: {evidence}")
        (ev_dir / "sub-server.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
        print(f"Subscription server evidence written to {ev_dir}")
    finally:
        kill_pid(proc.pid)


def cmd_cleanup(args: argparse.Namespace) -> None:
    work = Path(args.work).resolve()
    p = state_path(work)
    if p.exists():
        st = json.loads(p.read_text(encoding="utf-8"))
        for pid in [st.get("pid", 0), *(st.get("extra_pids") or [])]:
            kill_pid(int(pid))
    if work.exists():
        shutil.rmtree(work, ignore_errors=True)
    print(f"Cleaned up {work}")


def main() -> None:
    parser = argparse.ArgumentParser(description="tunx verification harness")
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("build", "launch", "doctor", "cleanup"):
        p = sub.add_parser(name)
        p.add_argument("--work", required=True)
        if name == "launch":
            p.add_argument("--port", type=int, default=0)

    p_seed = sub.add_parser("seed")
    p_seed.add_argument("--work", required=True)
    p_seed.add_argument("--sub-port", type=int, default=0)

    for name in ("drive-web-state", "drive-cli-status", "drive-sub-server"):
        p = sub.add_parser(name)
        p.add_argument("--work", required=True)
        p.add_argument("--evidence", required=True)

    args = parser.parse_args()
    dispatch = {
        "build": cmd_build,
        "seed": cmd_seed,
        "launch": cmd_launch,
        "doctor": cmd_doctor,
        "drive-web-state": cmd_drive_web_state,
        "drive-cli-status": cmd_drive_cli_status,
        "drive-sub-server": cmd_drive_sub_server,
        "cleanup": cmd_cleanup,
    }
    dispatch[args.command](args)


if __name__ == "__main__":
    main()
