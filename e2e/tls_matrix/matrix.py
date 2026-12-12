"""Run CLIs through a TLS-intercepting proxy whose CA is trusted only via env vars.

For each CLI and case, PASS means the request reached the proxy over TLS
(the client trusted the proxy CA); FAIL means the client rejected it.
"""

import io
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

import certifi

ROOT = Path(tempfile.mkdtemp(prefix="tlsmatrix-"))
HOME = ROOT / "home"
HOST_LOG = ROOT / "hosts.log"
PORT = 8899
PROXY = f"http://127.0.0.1:{PORT}"

OS = {"Darwin": "darwin", "Linux": "linux", "Windows": "windows"}[platform.system()]
ARCH = {"x86_64": "x86_64", "AMD64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}[
    platform.machine()
]
EXE = ".exe" if OS == "windows" else ""


def gh_asset(repo, tag, name):
    return f"https://github.com/{repo}/releases/download/{tag}/{name}"


def pup_url(v):
    o = {"darwin": "Darwin", "linux": "Linux", "windows": "Windows"}[OS]
    ext = "zip" if OS == "windows" else "tar.gz"
    a = "x86_64" if OS == "windows" else ARCH
    return gh_asset("DataDog/pup", f"v{v}", f"pup_{v}_{o}_{a}.{ext}")


def xurl_url(v):
    o = {"darwin": "Darwin", "linux": "Linux", "windows": "Windows"}[OS]
    ext = "zip" if OS == "windows" else "tar.gz"
    return gh_asset("xdevplatform/xurl", f"v{v}", f"xurl_{o}_{ARCH}.{ext}")


def gh_url(v):
    o = {"darwin": "macOS", "linux": "linux", "windows": "windows"}[OS]
    a = {"x86_64": "amd64", "arm64": "arm64"}[ARCH]
    ext = "tar.gz" if OS == "linux" else "zip"
    return gh_asset("cli/cli", f"v{v}", f"gh_{v}_{o}_{a}.{ext}")


def databricks_url(v):
    a = {"x86_64": "amd64", "arm64": "arm64"}[ARCH]
    return gh_asset("databricks/cli", f"v{v}", f"databricks_cli_{v}_{OS}_{a}.zip")


def supabase_url(v):
    a = {"x86_64": "amd64", "arm64": "arm64"}[ARCH]
    name = f"supabase_{OS}_{a}.tar.gz"
    return gh_asset("supabase/cli", f"v{v}", name)


def ramp_url(v):
    a = {"x86_64": "amd64", "arm64": "arm64"}[ARCH]
    if OS == "windows" and a != "amd64":
        return None
    return gh_asset("ramp-public/ramp-cli", f"v{v}", f"ramp-{OS}-{a}.tar.gz")


def gws_url(v):
    triple = {
        ("darwin", "arm64"): "aarch64-apple-darwin",
        ("darwin", "x86_64"): "x86_64-apple-darwin",
        ("linux", "arm64"): "aarch64-unknown-linux-musl",
        ("linux", "x86_64"): "x86_64-unknown-linux-musl",
        ("windows", "x86_64"): "x86_64-pc-windows-msvc",
    }.get((OS, ARCH))
    if not triple:
        return None
    ext = "zip" if OS == "windows" else "tar.gz"
    return gh_asset("googleworkspace/cli", f"v{v}", f"google-workspace-cli-{triple}.{ext}")


def fetch(url, dest):
    dest.mkdir(parents=True, exist_ok=True)
    data = urllib.request.urlopen(url, timeout=120).read()
    if url.endswith(".zip"):
        zipfile.ZipFile(io.BytesIO(data)).extractall(dest)
    else:
        tarfile.open(fileobj=io.BytesIO(data)).extractall(dest)
    return dest


def find_exe(dest, names):
    for name in names:
        for p in sorted(dest.rglob(name + EXE)):
            if p.is_file():
                p.chmod(0o755)
                return p
    raise FileNotFoundError(f"{names} in {dest}")


def seed_configs():
    (HOME / ".config" / "ramp").mkdir(parents=True, exist_ok=True)
    (HOME / ".config" / "ramp" / "config.toml").write_text(
        'environment = "production"\n\n[production]\naccess_token = "proxy-injected"\n'
    )
    (HOME / ".xurl").write_text(
        "apps:\n  matrix:\n    client_id: placeholder\n    client_secret: placeholder\n"
        "    default_user: user\n    oauth2_tokens:\n      user:\n        type: oauth2\n"
        "        oauth2:\n          access_token: proxy-injected\n          refresh_token: ''\n"
        "          expiration_time: 0\ndefault_app: matrix\n"
    )


def start_proxy():
    confdir = ROOT / "mitm"
    env = {**os.environ, "MATRIX_HOST_LOG": str(HOST_LOG)}
    log = open(ROOT / "mitm.log", "w")
    proc = subprocess.Popen(
        [
            shutil.which("mitmdump"),
            "--listen-host", "127.0.0.1", "-p", str(PORT),
            "--set", f"confdir={confdir}",
            "--set", "connection_strategy=lazy",
            "-s", str(Path(__file__).with_name("answer.py")),
        ],
        env=env, stdout=log, stderr=subprocess.STDOUT,
    )
    ca = confdir / "mitmproxy-ca-cert.pem"
    for _ in range(120):
        if ca.exists():
            break
        time.sleep(0.5)
    time.sleep(2)
    global MITM_CA
    MITM_CA = ca
    bundle = ROOT / "bundle.pem"
    bundle.write_text(Path(certifi.where()).read_text().rstrip() + "\n" + ca.read_text())
    return proc, bundle


def base_env():
    env = {
        k: v for k, v in os.environ.items()
        if k.upper() not in {
            "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
            "NODE_EXTRA_CA_CERTS", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY",
            "GODEBUG", "GH_TOKEN", "GITHUB_TOKEN", "GH_HOST", "GH_ENTERPRISE_TOKEN",
            "DD_API_KEY", "DD_APP_KEY", "DD_SITE", "GOOGLE_WORKSPACE_CLI_TOKEN", "AWS_CA_BUNDLE",
        }
    }
    env.update(HOME=str(HOME), USERPROFILE=str(HOME), XDG_CONFIG_HOME=str(HOME / ".config"))
    return env


def run(exe, args, env, host, timeout=60):
    HOST_LOG.write_text("")
    try:
        out = subprocess.run(
            [str(exe), *args], env=env, capture_output=True, text=True,
            timeout=timeout, stdin=subprocess.DEVNULL,
        )
        text = (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired as e:
        text = f"timeout: {(e.stdout or b'')[-200:]!r}"
    ok = host in HOST_LOG.read_text().split()
    return ok, text


def first_error(text):
    for line in text.splitlines():
        low = line.lower()
        if any(k in low for k in ("certif", "x509", "tls", "ssl", "trust")):
            return line.strip()[:160]
    return text.replace("\n", " ")[:160]


def tools(bundle):
    ca = {"SSL_CERT_FILE": str(bundle), "REQUESTS_CA_BUNDLE": str(bundle)}
    go_override = {**ca, "GODEBUG": "x509sslcertoverrideplatform=1"}
    node = {"NODE_EXTRA_CA_CERTS": str(bundle)}
    dd = {"DD_API_KEY": "x", "DD_APP_KEY": "x", "DD_SITE": "datadoghq.com", "PUP_NO_UPDATE_CHECK": "1", "DD_TOKEN_STORAGE": "file", "PUP_CONFIG_DIR": str(HOME / "pup")}
    sb = {"SUPABASE_ACCESS_TOKEN": "sbp_" + "0" * 40}
    db = {"DATABRICKS_HOST": "https://dbc-00000000-0000.cloud.databricks.com", "DATABRICKS_TOKEN": "x"}
    gws = {"GOOGLE_WORKSPACE_CLI_TOKEN": "x"}
    t = []
    pup_cmd = ["monitors", "list"]
    for v in ("2.3.8", "3.2.2"):
        t.append(("pup", v, pup_url(v), ["pup"], pup_cmd, dd, "api.datadoghq.com", {"SSL_CERT_FILE": ca}))
    if os.environ.get("PUP_PATCHED"):
        t.append(("pup", "patched", Path(os.environ["PUP_PATCHED"]), ["pup"], pup_cmd, dd,
                  "api.datadoghq.com", {"SSL_CERT_FILE": ca}))
    for v in ("1.1.0", "1.3.4"):
        t.append(("xurl", v, xurl_url(v), ["xurl"], ["--auth", "app", "/2/users/me"], {}, "api.x.com",
                  {"SSL_CERT_FILE": ca, "SSL_CERT_FILE+GODEBUG": go_override}))
    if os.environ.get("XURL_PATCHED"):
        t.append(("xurl", "patched (go 1.27)", Path(os.environ["XURL_PATCHED"]), ["xurl"],
                  ["--auth", "app", "/2/users/me"], {}, "api.x.com", {"SSL_CERT_FILE": ca}))
    t.append(("gh", "2.103.3", gh_url("2.103.3"), ["gh"], ["api", "user"], {"GH_TOKEN": "x"},
              "api.github.com", {"SSL_CERT_FILE": ca}))
    for v in ("1.17.0", "1.31.0"):
        t.append(("databricks", v, databricks_url(v), ["databricks"], ["current-user", "me"], db,
                  "dbc-00000000-0000.cloud.databricks.com",
                  {"SSL_CERT_FILE": ca, "SSL_CERT_FILE+GODEBUG": go_override}))
    for v in ("2.78.1", "2.122.1", "3.6.0"):
        t.append(("supabase", v, supabase_url(v), ["supabase"], ["projects", "list"], sb,
                  "api.supabase.com",
                  {"none (agi today)": {}, "SSL_CERT_FILE": ca, "NODE_EXTRA_CA_CERTS": node,
                   "SSL_CERT_FILE+GODEBUG": go_override}))
    for v in ("0.1.4", "0.2.127"):
        t.append(("ramp", v, ramp_url(v), ["ramp", f"ramp-{OS}-amd64", f"ramp-{OS}-arm64"],
                  ["--no-input", "--agent", "users", "list"], {"RAMP_ENVIRONMENT": "production"},
                  "api.ramp.com", {"SSL_CERT_FILE": ca}))
    t.append(("gws", "0.22.5", gws_url("0.22.5"), ["gws"], ["drive", "files", "list"], gws,
              "www.googleapis.com", {"SSL_CERT_FILE": ca}))
    if os.environ.get("META_BIN"):
        t.append(("meta", "1.2.0", Path(os.environ["META_BIN"]), ["meta"],
                  ["--no-input", "ads", "campaign", "list"],
                  {"ACCESS_TOKEN": "x", "AD_ACCOUNT_ID": "act_1"}, "graph.facebook.com", {"SSL_CERT_FILE": ca}))
    return t


def main():
    HOME.mkdir(parents=True)
    seed_configs()
    proc, bundle = start_proxy()
    rows = [f"## {OS}/{ARCH}", "", "| CLI | version | env | via proxy | detail |", "|---|---|---|---|---|"]
    failures_expected = 0
    try:
        for name, ver, src, exe_names, args, env_extra, host, cases in tools(bundle):
            if src is None:
                rows.append(f"| {name} | {ver} | - | n/a | no release for {OS}/{ARCH} |")
                continue
            try:
                exe = src if isinstance(src, Path) else find_exe(fetch(src, ROOT / f"{name}-{ver}"), exe_names)
            except Exception as e:  # noqa: BLE001
                rows.append(f"| {name} | {ver} | - | n/a | download failed: {e} |")
                continue
            if name == "xurl":
                subprocess.run([str(exe), "auth", "app-only", "proxy-injected"], env=base_env(),
                               capture_output=True, timeout=30)
            proxied = {**base_env(), **env_extra, "HTTPS_PROXY": PROXY, "https_proxy": PROXY}
            ok, text = run(exe, args, proxied, host)
            rows.append(f"| {name} | {ver} | control: no CA env | {'PASS' if ok else 'FAIL'} | {first_error(text) if not ok else ''} |")
            if ok:
                failures_expected += 1
            for label, case_env in cases.items():
                ok, text = run(exe, args, {**proxied, **case_env}, host)
                rows.append(f"| {name} | {ver} | {label} | {'PASS' if ok else 'FAIL'} | {'' if ok else first_error(text)} |")
            if name == "pup":
                for label, case_env in (("direct, no CA env", {}), ("direct, SSL_CERT_FILE", {"SSL_CERT_FILE": str(bundle)}),
                                         ("direct, SSL_CERT_FILE=proxy CA only", {"SSL_CERT_FILE": str(MITM_CA)})):
                    out = subprocess.run([str(exe), *args], env={**base_env(), **env_extra, **case_env},
                                         capture_output=True, text=True, timeout=60)
                    text = out.stdout + out.stderr
                    ok = any(k in text for k in ("401", "403", "Unauthorized", "Forbidden"))
                    rows.append(f"| pup | {ver} | {label} (real api.datadoghq.com) | {'PASS' if ok else 'FAIL'} | {'' if ok else first_error(text)} |")
    finally:
        proc.terminate()
    report = "\n".join(rows) + "\n"
    print(report)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(report)
    Path(os.environ.get("MATRIX_REPORT", ROOT / "report.md")).write_text(report)
    if failures_expected:
        print("WARNING: a control case passed; the proxy CA is trusted outside env vars", file=sys.stderr)


if __name__ == "__main__":
    main()
