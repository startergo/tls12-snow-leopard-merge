#!/usr/bin/env python3
"""
tranco_audit.py — Tranco HTTPS baseline, failure classifier, and pre-release
regression gate for the Snow Leopard 10.6.8 Security.framework TLS 1.2 backport.

Subcommands:
  fetch     Download/cache Tranco top-1m list and slice top N hosts
  probe     Deploy & run tools/tls_probe.c on slmacpro (10.6.8) via SSH
  classify  Diagnose every failing/untrusted host with modern OpenSSL + ri_probe
  report    Generate ranked report.md + regression_hosts.txt
  regress   Re-probe regression_hosts.txt on slmacpro and diff against baseline
  all       Run fetch -> probe -> classify -> report end-to-end
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import io
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parent
CACHE_DIR = TOOLS_DIR / "tranco_cache"
RUNS_DIR = TOOLS_DIR / "runs"
ANCHORS_PEM = REPO_ROOT / "vendor" / "anchors" / "ssl_anchors.pem"

sys.path.insert(0, str(TOOLS_DIR))
import ri_probe  # noqa: E402

# Mirror KnownCipherSpecs (AES-GCM, AES-CBC-SHA256, AES-CBC-SHA1 over ECDHE/RSA)
OUR_TLS12_CIPHERS = (
    "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384:"
    "AES256-GCM-SHA384:AES128-GCM-SHA256:"
    "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:"
    "AES128-SHA256:AES256-SHA256:"
    "ECDHE-RSA-AES128-SHA256:ECDHE-ECDSA-AES128-SHA256:"
    "ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA:"
    "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:"
    "AES128-SHA:AES256-SHA:@SECLEVEL=0"
)
OUR_GROUPS = "P-256:P-384:P-521"
OUR_SIGALGS = "RSA+SHA256:RSA+SHA384:RSA+SHA512:ECDSA+SHA256:ECDSA+SHA384:RSA+SHA1"
PSS_SIGALGS = (
    "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:"
    "rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:"
    "ECDSA+SHA256:ECDSA+SHA384"
)
ED25519_SIGALGS = "ed25519:ed448:ECDSA+SHA256:ECDSA+SHA384"
CHACHA_CIPHERS = "ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-CHACHA20-POLY1305"
DHE_CIPHERS = (
    "DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:"
    "DHE-RSA-AES128-SHA256:DHE-RSA-AES256-SHA256"
)


def default_openssl() -> str:
    for cand in (
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/opt/local/bin/openssl",
        shutil.which("openssl") or "",
    ):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    raise RuntimeError("No modern openssl binary found; pass --openssl")


def make_run_dir(run_dir: str | None, prefix: str = "run") -> Path:
    if run_dir:
        p = Path(run_dir)
    else:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        p = RUNS_DIR / f"{prefix}-{ts}"
    p.mkdir(parents=True, exist_ok=True)
    return p


def fetch_tranco(count: int, list_id: str | None, out_hosts: Path) -> dict[str, Any]:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    tag = list_id or datetime.now(timezone.utc).strftime("latest-%Y%m%d")
    cached_csv = CACHE_DIR / f"tranco-{tag}.csv"

    if not cached_csv.exists():
        url = (
            f"https://tranco-list.eu/download/{list_id}/1000000"
            if list_id
            else "https://tranco-list.eu/top-1m.csv.zip"
        )
        print(f"[fetch] downloading {url} ...", file=sys.stderr)
        req = urllib.request.Request(url, headers={"User-Agent": "tranco_audit/1.0"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
        if url.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                name = zf.namelist()[0]
                cached_csv.write_bytes(zf.read(name))
        else:
            cached_csv.write_bytes(raw)
    else:
        print(f"[fetch] using cached {cached_csv}", file=sys.stderr)

    hosts: list[str] = []
    with cached_csv.open("r", encoding="utf-8", errors="ignore") as f:
        reader = csv.reader(f)
        for row in reader:
            if not row:
                continue
            dom = row[-1].strip().lower()
            if dom and "." in dom and not dom.startswith("#"):
                hosts.append(dom)
                if len(hosts) >= count:
                    break

    out_hosts.write_text("\n".join(hosts) + "\n", encoding="utf-8")
    print(f"[fetch] wrote {len(hosts)} hosts -> {out_hosts}", file=sys.stderr)
    return {"tranco_tag": tag, "cached_csv": str(cached_csv), "count": len(hosts)}


def ssh_cmd(ssh_host: str, cmd: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["ssh", "-o", "ConnectTimeout=15", ssh_host, cmd],
        text=True,
        capture_output=True,
        check=check,
    )


def deploy_and_probe(
    ssh_host: str,
    hosts_file: Path,
    out_tsv: Path,
    jobs: int = 8,
    extra_flags: list[str] | None = None,
    dyld_fw_path: str | None = None,
    arch: str = "x86_64",
) -> dict[str, Any]:
    remote_dir = "~/tls-probe"
    probe_src = TOOLS_DIR / "tls_probe.c"

    print(f"[probe] syncing tls_probe.c + hosts to {ssh_host}:{remote_dir}", file=sys.stderr)
    ssh_cmd(ssh_host, f"mkdir -p {remote_dir}")
    subprocess.run(
        ["scp", "-q", str(probe_src), str(hosts_file), f"{ssh_host}:{remote_dir}/"],
        check=True,
    )

    remote_hosts = f"{remote_dir}/{hosts_file.name}"
    build_cmd = (
        f"cd {remote_dir} && "
        f"/Developer/usr/bin/llvm-gcc-4.2 -arch {shlex.quote(arch)} -mmacosx-version-min=10.6 "
        f"-std=gnu99 -O2 -Wall -o tls_probe tls_probe.c "
        f"-framework Security -framework CoreFoundation"
    )
    print(f"[probe] compiling on {ssh_host} ({arch})...", file=sys.stderr)
    cp = ssh_cmd(ssh_host, build_cmd, check=False)
    if cp.returncode != 0:
        raise RuntimeError(f"Compile failed on {ssh_host}:\n{cp.stdout}\n{cp.stderr}")

    flags = ["--jobs", str(jobs)] + (extra_flags or [])
    quoted_flags = " ".join(shlex.quote(str(f)) for f in flags)
    env_prefix = f"DYLD_FRAMEWORK_PATH={shlex.quote(dyld_fw_path)} " if dyld_fw_path else ""
    run_cmd = (
        f"cd {remote_dir} && {env_prefix}./tls_probe {quoted_flags} "
        f"< {shlex.quote(hosts_file.name)} > sl_results.tsv"
    )
    print(f"[probe] running on {ssh_host}: {run_cmd}", file=sys.stderr)
    t0 = time.monotonic()
    cp = subprocess.run(
        ["ssh", "-o", "ConnectTimeout=15", ssh_host, run_cmd],
        text=True,
    )
    elapsed = time.monotonic() - t0
    if cp.returncode != 0:
        raise RuntimeError(f"tls_probe exited with rc={cp.returncode}")

    subprocess.run(
        ["scp", "-q", f"{ssh_host}:{remote_dir}/sl_results.tsv", str(out_tsv)],
        check=True,
    )
    print(f"[probe] copied results ({elapsed:.1f}s) -> {out_tsv}", file=sys.stderr)

    header_line = ""
    with out_tsv.open("r", encoding="utf-8", errors="ignore") as f:
        first = f.readline().strip()
        if first.startswith("#"):
            header_line = first
    return {"ssh_host": ssh_host, "elapsed_sec": round(elapsed, 1), "header": header_line}


def load_tsv(tsv_path: Path) -> tuple[str, list[dict[str, str]]]:
    header_meta = ""
    rows: list[dict[str, str]] = []
    with tsv_path.open("r", encoding="utf-8", errors="ignore") as f:
        lines = []
        for line in f:
            if line.startswith("#"):
                header_meta = line.strip()
                continue
            lines.append(line)
    reader = csv.DictReader(lines, delimiter="\t")
    for row in reader:
        if row.get("host"):
            rows.append(row)
    return header_meta, rows


def local_tcp_check(host: str, port: int = 443, timeout: float = 3.0) -> tuple[str, str]:
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except OSError as e:
        return ("dns_fail", str(e))
    last_err = "connect_failed"
    for family, socktype, proto, _, sockaddr in infos[:4]:
        s = socket.socket(family, socktype, proto)
        s.settimeout(timeout)
        try:
            s.connect(sockaddr)
            s.close()
            return ("ok", sockaddr[0])
        except OSError as e:
            last_err = str(e)
            s.close()
    return ("tcp_fail", last_err)


def run_openssl(
    openssl_bin: str, host: str, extra_args: list[str], port: int = 443, timeout: float = 12.0
) -> dict[str, Any]:
    cmd = [
        openssl_bin,
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        host,
        *extra_args,
    ]
    try:
        cp = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "timeout": True, "rc": -1, "stdout": "", "stderr": "timeout"}

    out = cp.stdout
    err = cp.stderr
    combined = out + "\n" + err
    established = ("CONNECTION ESTABLISHED" in combined) or (
        "---" in combined and "Cipher is " in combined and "Cipher is (NONE)" not in combined
    )
    ok = (cp.returncode == 0) and established

    proto = ""
    cipher = ""
    sigtype = ""
    temp_key = ""
    verify_line = ""
    verify_code = ""
    ems_line = ""
    for line in combined.splitlines():
        ls = line.strip()
        if ls.startswith("Protocol version:") or ls.startswith("Protocol  :"):
            proto = ls.split(":", 1)[1].strip()
        elif ls.startswith("Ciphersuite:") or ls.startswith("Cipher    :"):
            cipher = ls.split(":", 1)[1].strip()
        elif ls.startswith("Signature type:") or ls.startswith("Peer signature type:"):
            sigtype = ls.split(":", 1)[1].strip()
        elif ls.startswith("Peer Temp Key:") or ls.startswith("Server Temp Key:"):
            temp_key = ls.split(":", 1)[1].strip()
        elif ls.startswith("Verification:") or ls.startswith("Verification error:"):
            verify_line = ls
        elif ls.startswith("Verify return code:"):
            verify_code = ls.split(":", 1)[1].strip()
        elif "Extended master secret:" in ls:
            ems_line = ls

    return {
        "ok": ok,
        "rc": cp.returncode,
        "proto": proto,
        "cipher": cipher,
        "sigtype": sigtype,
        "temp_key": temp_key,
        "verify": verify_line,
        "verify_code": verify_code,
        "ems_line": ems_line,
        "stderr_tail": "\n".join(err.strip().splitlines()[-4:]),
    }


def is_trust_ok(row: dict[str, str]) -> bool:
    tr = row.get("trust_result", "skipped")
    return tr in ("unspecified", "proceed")


def classify_one(
    row: dict[str, str],
    openssl_bin: str,
    cache_dir: Path,
    ems_api_present: bool,
) -> dict[str, Any]:
    host = row["host"]
    sl_status = row["status"]
    trust_ok = is_trust_ok(row)

    # Fast path: completely healthy on Snow Leopard
    if sl_status == "ok" and trust_ok:
        return {
            "host": host,
            "category": "ok",
            "detail": "",
            "sl": row,
        }

    # Load cached modern-OpenSSL probes if present
    safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", host)
    cache_file = cache_dir / f"{safe_name}.json"
    probes: dict[str, Any] = {}
    if cache_file.exists():
        try:
            probes = json.loads(cache_file.read_text(encoding="utf-8"))
        except Exception:
            probes = {}

    def get_probe(name: str, args: list[str]) -> dict[str, Any]:
        if name not in probes:
            probes[name] = run_openssl(openssl_bin, host, args)
        return probes[name]

    def get_ri(name: str, no_ri: bool, no_ems: bool) -> dict[str, Any]:
        if name not in probes:
            probes[name] = ri_probe.probe_host(
                host, include_ri_scsv=(not no_ri), include_ems=(not no_ems)
            )
        return probes[name]

    def save_cache() -> None:
        cache_file.write_text(json.dumps(probes, indent=2), encoding="utf-8")

    # Step A: local reachability
    if "local_tcp" not in probes:
        st, info = local_tcp_check(host)
        probes["local_tcp"] = {"status": st, "info": info}
    lt = probes["local_tcp"]
    if lt["status"] == "dns_fail":
        save_cache()
        return {"host": host, "category": "dns_fail", "detail": lt["info"], "sl": row}
    if lt["status"] != "ok":
        save_cache()
        return {"host": host, "category": "dead_or_non_https", "detail": lt["info"], "sl": row}

    # Step B: modern default OpenSSL probe
    p_def = get_probe("default", ["-brief"])
    if not p_def["ok"]:
        save_cache()
        return {
            "host": host,
            "category": "dead_or_non_https",
            "detail": p_def.get("stderr_tail", ""),
            "sl": row,
            "probes": probes,
        }

    # Step C: SL crash/timeout/tcp_fail while locally reachable
    if sl_status == "crash":
        save_cache()
        return {"host": host, "category": "sl_crash", "detail": f"sig/rc={row.get('errno')}", "sl": row, "probes": probes}
    if sl_status == "http_timeout":
        # Handshake + trust completed; server did not answer the HTTP request in time.
        save_cache()
        return {
            "host": host,
            "category": "http_timeout",
            "detail": f"proto={row.get('protocol')} cipher={row.get('cipher')} trust={row.get('trust_result')}",
            "sl": row,
            "probes": probes,
        }
    if sl_status == "timeout":
        save_cache()
        return {"host": host, "category": "sl_timeout", "detail": f"osstatus={row.get('osstatus')}", "sl": row, "probes": probes}
    if sl_status in ("dns_fail", "tcp_fail"):
        save_cache()
        return {"host": host, "category": "sl_net_fail", "detail": f"{sl_status} errno={row.get('errno')}", "sl": row, "probes": probes}

    # Step D: Handshake succeeded, trust failed
    if sl_status == "ok" and not trust_ok:
        p_ver_ours = get_probe(
            "verify_ours",
            ["-tls1_2", "-no-CAfile", "-CAfile", str(ANCHORS_PEM), "-verify_hostname", host],
        )
        p_ver_sys = get_probe("verify_sys", ["-tls1_2", "-verify_hostname", host])
        ours_code = p_ver_ours.get("verify_code", "")
        sys_code = p_ver_sys.get("verify_code", "")
        if "0 (ok)" in sys_code and "0 (ok)" not in ours_code:
            sub = "anchor_missing"
        elif "21" in ours_code.split(" ")[0] or "unable to verify the first certificate" in ours_code:
            sub = "missing_intermediate"
        elif "20" in ours_code.split(" ")[0] or "unable to get local issuer certificate" in ours_code:
            sub = "no_issuer_sent"
        elif "expired" in ours_code.lower() or "expired" in sys_code.lower():
            sub = "expired"
        elif "hostname mismatch" in ours_code.lower() or "hostname mismatch" in sys_code.lower():
            sub = "hostname_mismatch"
        elif "self-signed" in ours_code.lower() or "self signed" in ours_code.lower():
            sub = "self_signed"
        elif "0 (ok)" in ours_code:
            sub = "sl_trust_rejects_valid_chain"
        else:
            sub = "other"
        save_cache()
        return {
            "host": host,
            "category": f"cert_or_anchor:{sub}",
            "detail": f"trust={row.get('trust_result')}({row.get('trust_err')}) ours={ours_code} sys={sys_code}",
            "sl": row,
            "probes": probes,
        }

    # Step E: Handshake succeeded (protocol != none), HTTP failed
    if sl_status == "http_fail":
        save_cache()
        return {
            "host": host,
            "category": "http_fail",
            "detail": f"proto={row.get('protocol')} cipher={row.get('cipher')} err={row.get('errname')}({row.get('osstatus')})",
            "sl": row,
            "probes": probes,
        }

    # Step F: TLS handshake failure classification
    p_13 = get_probe("tls13", ["-tls1_3", "-brief"])
    p_12 = get_probe("tls12", ["-tls1_2", "-brief"])

    if p_13["ok"] and not p_12["ok"]:
        save_cache()
        return {
            "host": host,
            "category": "tls13_only",
            "detail": f"tls13={p_13['cipher']} tls12_err={p_12.get('stderr_tail', '')}",
            "sl": row,
            "probes": probes,
        }

    if not p_12["ok"]:
        p_11 = get_probe("tls11", ["-tls1_1", "-cipher", "ALL:@SECLEVEL=0", "-brief"])
        p_10 = get_probe("tls10", ["-tls1", "-cipher", "ALL:@SECLEVEL=0", "-brief"])
        if p_11["ok"]:
            cat = "tls11_only"
        elif p_10["ok"]:
            cat = "tls10_only"
        else:
            cat = "unclassified"
        save_cache()
        return {"host": host, "category": cat, "detail": p_12.get("stderr_tail", ""), "sl": row, "probes": probes}

    # TLS 1.2 works in modern OpenSSL — isolate which requirement we lack
    reasons: list[str] = []

    p_noems = get_probe("tls12_noems", ["-tls1_2", "-no_ems", "-brief"])
    if not p_noems["ok"]:
        reasons.append("requires_ems")

    p_p256 = get_probe("tls12_p256", ["-tls1_2", "-groups", OUR_GROUPS, "-brief"])
    if not p_p256["ok"]:
        p_x25519 = get_probe("tls12_x25519", ["-tls1_2", "-groups", "X25519", "-brief"])
        if p_x25519["ok"]:
            reasons.append("requires_x25519")
        else:
            reasons.append("requires_other_group")

    p_ciph = get_probe("tls12_ourciphers", ["-tls1_2", "-cipher", OUR_TLS12_CIPHERS, "-brief"])
    if not p_ciph["ok"]:
        p_chacha = get_probe("tls12_chacha", ["-tls1_2", "-cipher", CHACHA_CIPHERS, "-brief"])
        if p_chacha["ok"]:
            reasons.append("requires_chacha20")
        else:
            p_dhe = get_probe("tls12_dhe", ["-tls1_2", "-cipher", DHE_CIPHERS, "-brief"])
            if p_dhe["ok"]:
                reasons.append("requires_dhe")
            else:
                reasons.append("other_cipher")

    p_sig = get_probe("tls12_oursig", ["-tls1_2", "-sigalgs", OUR_SIGALGS, "-brief"])
    if not p_sig["ok"]:
        p_pss = get_probe("tls12_pss", ["-tls1_2", "-sigalgs", PSS_SIGALGS, "-brief"])
        p_ed = get_probe("tls12_ed25519", ["-tls1_2", "-sigalgs", ED25519_SIGALGS, "-brief"])
        if p_pss["ok"]:
            reasons.append("requires_rsapss")
        elif p_ed["ok"]:
            reasons.append("requires_ed25519")
        else:
            reasons.append("requires_other_sigalg")

    # Test RFC 5746 renegotiation_info requirement via raw ClientHello
    ri_without = get_ri("ri_no_ri", no_ri=True, no_ems=False)
    ri_with = get_ri("ri_with_ri", no_ri=False, no_ems=False)
    if (not ri_without.get("ok")) and ri_with.get("ok"):
        reasons.append("requires_reneg_info")

    if reasons:
        save_cache()
        return {
            "host": host,
            "category": "+".join(reasons),
            "detail": f"sl={row.get('errname')}({row.get('osstatus')}) tls12={p_12['cipher']}",
            "sl": row,
            "probes": probes,
        }

    if ems_api_present and ri_with.get("ems_echoed") and row.get("ems") == "0":
        save_cache()
        return {
            "host": host,
            "category": "parse_mismatch",
            "detail": f"ri_probe saw EMS echoed, SL reported ems=0 err={row.get('errname')}",
            "sl": row,
            "probes": probes,
        }

    # Check if OpenSSL acting "exact as us" succeeds (points to a SecureTransport bug/quirk)
    p_exact = get_probe(
        "exact",
        [
            "-tls1_2",
            "-cipher",
            OUR_TLS12_CIPHERS,
            "-groups",
            OUR_GROUPS,
            "-sigalgs",
            OUR_SIGALGS,
            "-brief",
        ],
    )

    if p_exact["ok"]:
        cat = "other_handshake_failure"
        detail = f"sl={row.get('errname')}({row.get('osstatus')}) exact_openssl={p_exact['cipher']}/{p_exact['sigtype']}"
    else:
        cat = "unclassified"
        detail = f"sl={row.get('errname')}({row.get('osstatus')}) exact_err={p_exact.get('stderr_tail', '')}"

    save_cache()
    return {"host": host, "category": cat, "detail": detail, "sl": row, "probes": probes}


def run_classify(run_dir: Path, openssl_bin: str, workers: int = 16) -> list[dict[str, Any]]:
    tsv_path = run_dir / "sl_results.tsv"
    header_meta, rows = load_tsv(tsv_path)
    ems_api = "ems_api=1" in header_meta
    cache_dir = run_dir / "openssl"
    cache_dir.mkdir(parents=True, exist_ok=True)

    need_work = [r for r in rows if not (r["status"] == "ok" and is_trust_ok(r))]
    print(
        f"[classify] {len(rows)} total rows, {len(need_work)} non-ok/untrusted to classify "
        f"(openssl={openssl_bin}, ems_api={int(ems_api)})",
        file=sys.stderr,
    )

    results: list[dict[str, Any]] = []
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(classify_one, row, openssl_bin, cache_dir, ems_api) for row in rows]
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())
            done += 1
            if done % 200 == 0 or done == len(rows):
                print(f"[classify] {done}/{len(rows)}", file=sys.stderr)

    # Preserve original host order
    order = {r["host"]: i for i, r in enumerate(rows)}
    results.sort(key=lambda x: order.get(x["host"], 10**9))

    out_jsonl = run_dir / "results.jsonl"
    with out_jsonl.open("w", encoding="utf-8") as f:
        for item in results:
            f.write(json.dumps(item) + "\n")
    print(f"[classify] wrote {out_jsonl}", file=sys.stderr)
    return results


def write_report(run_dir: Path, ok_sample_size: int = 100) -> None:
    jsonl_path = run_dir / "results.jsonl"
    items = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    total = len(items)
    if total == 0:
        print("[report] empty results", file=sys.stderr)
        return

    counts: Counter[str] = Counter()
    examples: dict[str, list[str]] = defaultdict(list)
    protos: Counter[str] = Counter()
    ciphers: Counter[str] = Counter()
    ems_counts: Counter[str] = Counter()
    ri_counts: Counter[str] = Counter()
    ok_latencies: list[int] = []

    for it in items:
        cat = it["category"]
        counts[cat] += 1
        if len(examples[cat]) < 6:
            examples[cat].append(it["host"])
        sl = it["sl"]
        if sl.get("status") == "ok":
            protos[sl.get("protocol", "?")] += 1
            ciphers[sl.get("cipher", "?")] += 1
            ems_counts[sl.get("ems", "-1")] += 1
            ri_counts[sl.get("ri", "-1")] += 1
            try:
                ok_latencies.append(int(sl.get("ms", "0")))
            except ValueError:
                pass

    live_total = total - counts["dns_fail"] - counts["dead_or_non_https"]
    ok_latencies.sort()

    def pct(p: float) -> int:
        if not ok_latencies:
            return 0
        idx = min(len(ok_latencies) - 1, int(len(ok_latencies) * p))
        return ok_latencies[idx]

    lines: list[str] = []
    lines.append(f"# Tranco HTTPS Audit Report ({run_dir.name})")
    lines.append("")
    lines.append(f"- **Total hosts probed:** {total}")
    lines.append(f"- **Reachable HTTPS hosts (modern OpenSSL OK):** {live_total}")
    lines.append(f"- **Snow Leopard OK (handshake + trust):** {counts['ok']} ({100.0 * counts['ok'] / max(1, live_total):.1f}% of reachable)")
    lines.append(f"- **Latency (OK hosts):** p50={pct(0.50)}ms  p90={pct(0.90)}ms  p99={pct(0.99)}ms")
    lines.append("")
    lines.append("## Ranked Failure Breakdown")
    lines.append("")
    lines.append("| Category | Count | % of total | % of reachable | Example hosts |")
    lines.append("|---|---:|---:|---:|---|")
    for cat, cnt in counts.most_common():
        ex = ", ".join(examples[cat])
        pct_all = 100.0 * cnt / total
        pct_live = "-" if cat in ("dns_fail", "dead_or_non_https") else f"{100.0 * cnt / max(1, live_total):.2f}%"
        lines.append(f"| `{cat}` | {cnt} | {pct_all:.2f}% | {pct_live} | {ex} |")

    lines.append("")
    lines.append("## Negotiated Parameters (SL OK hosts)")
    lines.append("")
    lines.append("- **Protocols:** " + ", ".join(f"{k}={v}" for k, v in protos.most_common()))
    lines.append("- **Top ciphers:** " + ", ".join(f"{k}={v}" for k, v in ciphers.most_common(10)))
    lines.append("- **EMS:** " + ", ".join(f"{k}={v}" for k, v in ems_counts.most_common()))
    lines.append("- **Renegotiation Info:** " + ", ".join(f"{k}={v}" for k, v in ri_counts.most_common()))
    lines.append("")

    report_path = run_dir / "report.md"
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Build reusable regression_hosts.txt:
    # all non-ok/non-dead hosts + stratified OK sample
    reg_hosts: list[str] = []
    seen: set[str] = set()
    ok_hosts: list[str] = []
    for it in items:
        cat = it["category"]
        h = it["host"]
        if cat == "ok":
            ok_hosts.append(h)
        elif cat not in ("dns_fail", "dead_or_non_https", "http_timeout"):
            if h not in seen:
                reg_hosts.append(h)
                seen.add(h)

    if ok_hosts and ok_sample_size > 0:
        step = max(1, len(ok_hosts) // ok_sample_size)
        for h in ok_hosts[::step][:ok_sample_size]:
            if h not in seen:
                reg_hosts.append(h)
                seen.add(h)

    reg_path = run_dir / "regression_hosts.txt"
    reg_path.write_text("\n".join(reg_hosts) + "\n", encoding="utf-8")
    print(f"[report] wrote {report_path} and {reg_path} ({len(reg_hosts)} regression hosts)", file=sys.stderr)
    print("\n".join(lines))


def run_regress(
    baseline_dir: Path,
    hosts_file: Path,
    ssh_host: str,
    jobs: int,
    dyld_fw_path: str | None,
    out_dir: Path,
) -> int:
    _, base_rows = load_tsv(baseline_dir / "sl_results.tsv")
    base_map = {r["host"]: r for r in base_rows}

    # Also load categories if classified
    cat_map: dict[str, str] = {}
    base_jsonl = baseline_dir / "results.jsonl"
    if base_jsonl.exists():
        for line in base_jsonl.read_text(encoding="utf-8").splitlines():
            if line.strip():
                it = json.loads(line)
                cat_map[it["host"]] = it["category"]

    new_tsv = out_dir / "sl_results.tsv"
    meta = deploy_and_probe(
        ssh_host, hosts_file, new_tsv, jobs=jobs, dyld_fw_path=dyld_fw_path
    )
    _, new_rows = load_tsv(new_tsv)

    requested_hosts: list[str] = []
    for raw_line in hosts_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = raw_line.strip()
        if not s or s.startswith("#"):
            continue
        if "," in s:
            s = s.split(",", 1)[1].strip()
        if s:
            requested_hosts.append(s)

    seen_new = {r["host"] for r in new_rows}
    missing = [h for h in requested_hosts if h not in seen_new]

    fixed: list[tuple[str, str, str]] = []
    regressed: list[tuple[str, str, str]] = []
    still_fail: list[tuple[str, str, str]] = []
    still_ok = 0

    for nr in new_rows:
        h = nr["host"]
        br = base_map.get(h)
        new_ok = (nr["status"] == "ok") and is_trust_ok(nr)
        if br is None:
            continue
        old_ok = (br["status"] == "ok") and is_trust_ok(br)
        old_cat = cat_map.get(h, br["status"])
        if old_ok and new_ok:
            still_ok += 1
        elif (not old_ok) and new_ok:
            fixed.append((h, old_cat, f"ems={nr.get('ems')} ri={nr.get('ri')} {nr.get('cipher')}"))
        elif old_ok and (not new_ok):
            regressed.append((h, f"{br['protocol']}/{br['cipher']}", f"{nr['status']}:{nr['errname']}({nr['osstatus']}) trust={nr['trust_result']}"))
        else:
            still_fail.append((h, old_cat, f"{nr['status']}:{nr['errname']}({nr['osstatus']}) trust={nr['trust_result']}"))

    summary = [
        f"# Regression Diff ({out_dir.name} vs {baseline_dir.name})",
        "",
        f"- **Header:** `{meta.get('header', '')}`",
        f"- **Requested:** {len(requested_hosts)} · **Reported:** {len(new_rows)} · **Missing:** {len(missing)}",
        f"- **Still OK:** {still_ok}",
        f"- **Fixed:** {len(fixed)}",
        f"- **Still failing:** {len(still_fail)}",
        f"- **REGRESSED:** {len(regressed)}",
        "",
    ]
    if fixed:
        summary.append("## Fixed")
        for h, old_c, info in fixed:
            summary.append(f"- `{h}` (was `{old_c}`) -> {info}")
        summary.append("")
    if regressed:
        summary.append("## REGRESSED")
        for h, old_i, new_i in regressed:
            summary.append(f"- `{h}` (was `{old_i}`) -> {new_i}")
        summary.append("")
    if missing:
        summary.append("## MISSING (omitted from probe output)")
        for h in missing:
            summary.append(f"- `{h}`")
        summary.append("")

    diff_md = out_dir / "regression_diff.md"
    diff_md.write_text("\n".join(summary) + "\n", encoding="utf-8")
    print("\n".join(summary))
    return 1 if (regressed or missing) else 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Tranco HTTPS audit & regression gate for 10.6.8 Security.framework")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_fetch = sub.add_parser("fetch")
    p_fetch.add_argument("--count", type=int, default=2000)
    p_fetch.add_argument("--list-id", default=None)
    p_fetch.add_argument("--run-dir", default=None)

    p_probe = sub.add_parser("probe")
    p_probe.add_argument("--run-dir", required=True)
    p_probe.add_argument("--hosts", default=None)
    p_probe.add_argument("--ssh-host", default="slmacpro")
    p_probe.add_argument("--jobs", type=int, default=8)
    p_probe.add_argument("--dyld-framework-path", default=None)

    p_cls = sub.add_parser("classify")
    p_cls.add_argument("--run-dir", required=True)
    p_cls.add_argument("--openssl", default=None)
    p_cls.add_argument("--workers", type=int, default=16)

    p_rep = sub.add_parser("report")
    p_rep.add_argument("--run-dir", required=True)
    p_rep.add_argument("--ok-sample", type=int, default=100)

    p_reg = sub.add_parser("regress")
    p_reg.add_argument("--baseline", required=True)
    p_reg.add_argument("--hosts", default=None)
    p_reg.add_argument("--ssh-host", default="slmacpro")
    p_reg.add_argument("--jobs", type=int, default=8)
    p_reg.add_argument("--dyld-framework-path", default=None)
    p_reg.add_argument("--run-dir", default=None)

    p_all = sub.add_parser("all")
    p_all.add_argument("--count", type=int, default=2000)
    p_all.add_argument("--list-id", default=None)
    p_all.add_argument("--ssh-host", default="slmacpro")
    p_all.add_argument("--jobs", type=int, default=8)
    p_all.add_argument("--openssl", default=None)
    p_all.add_argument("--workers", type=int, default=16)
    p_all.add_argument("--run-dir", default=None)
    p_all.add_argument("--dyld-framework-path", default=None)

    args = ap.parse_args()

    if args.cmd == "fetch":
        rdir = make_run_dir(args.run_dir, "tranco")
        meta = fetch_tranco(args.count, args.list_id, rdir / "hosts.txt")
        (rdir / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        print(str(rdir))
        return 0

    if args.cmd == "probe":
        rdir = Path(args.run_dir)
        hosts = Path(args.hosts) if args.hosts else (rdir / "hosts.txt")
        meta = deploy_and_probe(
            args.ssh_host,
            hosts,
            rdir / "sl_results.tsv",
            jobs=args.jobs,
            dyld_fw_path=args.dyld_framework_path,
        )
        print(json.dumps(meta, indent=2))
        return 0

    if args.cmd == "classify":
        rdir = Path(args.run_dir)
        ossl = args.openssl or default_openssl()
        run_classify(rdir, ossl, workers=args.workers)
        return 0

    if args.cmd == "report":
        write_report(Path(args.run_dir), ok_sample_size=args.ok_sample)
        return 0

    if args.cmd == "regress":
        bdir = Path(args.baseline)
        hosts = Path(args.hosts) if args.hosts else (bdir / "regression_hosts.txt")
        rdir = make_run_dir(args.run_dir, "regress")
        return run_regress(bdir, hosts, args.ssh_host, args.jobs, args.dyld_framework_path, rdir)

    if args.cmd == "all":
        rdir = make_run_dir(args.run_dir, "baseline")
        m1 = fetch_tranco(args.count, args.list_id, rdir / "hosts.txt")
        m2 = deploy_and_probe(
            args.ssh_host,
            rdir / "hosts.txt",
            rdir / "sl_results.tsv",
            jobs=args.jobs,
            dyld_fw_path=args.dyld_framework_path,
        )
        ossl = args.openssl or default_openssl()
        run_classify(rdir, ossl, workers=args.workers)
        write_report(rdir)
        (rdir / "meta.json").write_text(json.dumps({**m1, **m2, "openssl": ossl}, indent=2), encoding="utf-8")
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
