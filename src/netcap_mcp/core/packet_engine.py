"""Async CLI packet engine wrapping dumpcap, tshark, and capinfos."""

from __future__ import annotations

import asyncio
from collections import Counter
from datetime import datetime, timezone
import grp
import os
from pathlib import Path
import platform
import pwd
import re
import tempfile
from typing import Any

from netcap_mcp.config import (
    ALLOWED_DETAIL_MODES,
    ALLOWED_FOLLOW_MODES,
    ALLOWED_FOLLOW_PROTOS,
    ALLOWED_STATS,
    DEFAULT_FIELDS,
    STREAM_BUFFER_LIMIT,
    EngineError,
    build_pcap_path,
    find_binary,
    get_data_dir,
    get_pcaps_dir,
    get_reports_dir,
    get_shots_dir,
    resolve_existing_pcap,
)

_IFACE_RE = re.compile(r"^(\d+)\.\s+(\S+)(?:\s+\((.*)\))?$")
_CAPTURED_RE = re.compile(r"Packets captured:\s*(\d+)", re.IGNORECASE)
_BOOL_TRUE = frozenset({"1", "true", "yes"})

_AUDIT_FIELDS = (
    "frame.number",
    "ip.src",
    "ipv6.src",
    "dns.qry.name",
    "tls.handshake.extensions_server_name",
    "tcp.flags.reset",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.analysis.retransmission",
    "tcp.analysis.duplicate_ack",
    "tcp.analysis.zero_window",
    "icmp.type",
    "arp.opcode",
    "http.request.method",
    "http.host",
    "http.request.uri",
)

_ENV_TOOL_VERSION_ARGS: dict[str, list[str]] = {
    "python3": ["--version"],
    "git": ["--version"],
    "uv": ["--version"],
    "wireshark": ["--version"],
    "tshark": ["--version"],
    "dumpcap": ["--version"],
    "capinfos": ["--version"],
    "wmctrl": ["--version"],
    "xwininfo": ["-version"],
    "import": ["-version"],
    "xprop": ["-version"],
}


def _cli_env() -> dict[str, str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    return env


def _normalize_key(raw: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", raw.strip().lower()).strip("_")


def _is_truthy(value: str) -> bool:
    return value.strip().lower() in _BOOL_TRUE


def _truncate(text: str, max_chars: int) -> tuple[str, bool]:
    if len(text) <= max_chars:
        return text, False
    return text[:max_chars], True


async def _terminate_process(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is not None:
        return
    try:
        proc.terminate()
    except ProcessLookupError:
        return
    try:
        await asyncio.wait_for(proc.wait(), timeout=3.0)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except ProcessLookupError:
            return
        await proc.wait()


async def _run_cmd(
    args: list[str],
    timeout: float = 60.0,
    check: bool = True,
) -> tuple[int, str, str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=_cli_env(),
        )
    except FileNotFoundError as exc:
        raise EngineError(f"Command tidak ditemukan: {args[0]}") from exc
    except OSError as exc:
        raise EngineError(f"Gagal menjalankan '{args[0]}': {exc}") from exc

    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError as exc:
        await _terminate_process(proc)
        raise EngineError(f"Command '{args[0]}' melewati timeout {timeout}s.") from exc

    stdout = stdout_b.decode("utf-8", errors="replace")
    stderr = stderr_b.decode("utf-8", errors="replace")
    rc = proc.returncode if proc.returncode is not None else -1

    if check and rc != 0:
        detail = stderr.strip() or stdout.strip() or f"exit code {rc}"
        raise EngineError(f"'{Path(args[0]).name}' gagal ({rc}): {detail}")

    return rc, stdout, stderr


def _check_wireshark_group() -> bool:
    try:
        ws_group = grp.getgrnam("wireshark")
    except KeyError:
        return False

    if ws_group.gr_gid == os.getegid() or ws_group.gr_gid in os.getgroups():
        return True

    try:
        username = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        username = os.environ.get("USER", "")

    return username in ws_group.gr_mem


async def check_environment() -> dict[str, Any]:
    """Inspect Ubuntu display session, wireshark group, binaries, and data directories."""
    tools: dict[str, dict[str, Any]] = {}
    for name, ver_args in _ENV_TOOL_VERSION_ARGS.items():
        try:
            path = find_binary(name)
        except EngineError:
            tools[name] = {"available": False, "path": None, "version": None}
            continue

        version: str | None = None
        try:
            rc, out, err = await _run_cmd([path, *ver_args], timeout=5.0, check=False)
            combined = (out or err).strip()
            if combined:
                version = combined.splitlines()[0].strip()
            elif rc != 0:
                version = None
        except EngineError:
            version = None

        tools[name] = {"available": True, "path": path, "version": version}

    display = os.environ.get("DISPLAY", "").strip()
    in_group = _check_wireshark_group()

    cli_required = ("tshark", "dumpcap", "capinfos")
    gui_required = ("wireshark", "wmctrl", "xwininfo", "import")
    cli_ready = all(tools[t]["available"] for t in cli_required)
    gui_ready = all(tools[t]["available"] for t in gui_required) and bool(display)

    warnings: list[str] = []
    if not in_group:
        warnings.append(
            "User belum berada di grup 'wireshark'; live capture tanpa sudo mungkin gagal."
        )
    if not display:
        warnings.append(
            "Variabel DISPLAY kosong; kontrol GUI Wireshark/XWayland tidak bisa dijalankan."
        )
    for t in (*cli_required, *gui_required):
        if not tools[t]["available"]:
            warnings.append(f"Binary wajib '{t}' tidak ditemukan.")

    try:
        user_name = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        user_name = os.environ.get("USER", "unknown")

    return {
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "session_type": os.environ.get("XDG_SESSION_TYPE", "unknown"),
        "desktop": os.environ.get("XDG_CURRENT_DESKTOP", "unknown"),
        "display": display,
        "user": user_name,
        "in_wireshark_group": in_group,
        "cli_ready": cli_ready,
        "gui_ready": gui_ready,
        "tools": tools,
        "directories": {
            "data_dir": str(get_data_dir()),
            "pcaps_dir": str(get_pcaps_dir()),
            "shots_dir": str(get_shots_dir()),
            "reports_dir": str(get_reports_dir()),
        },
        "warnings": warnings,
    }


async def list_artifacts(kind: str = "all", limit: int = 50) -> dict[str, Any]:
    """List files stored under data/pcaps, data/shots, and data/reports."""
    mapping = {
        "pcaps": get_pcaps_dir(),
        "shots": get_shots_dir(),
        "reports": get_reports_dir(),
    }
    if kind == "all":
        selected = list(mapping.keys())
    elif kind in mapping:
        selected = [kind]
    else:
        raise EngineError(f"Jenis artefak tidak valid: {kind}")

    result_items: dict[str, list[dict[str, Any]]] = {}
    for bucket in selected:
        folder = mapping[bucket]
        entries: list[tuple[float, dict[str, Any]]] = []
        for entry in folder.iterdir():
            if not entry.is_file() or entry.name.startswith("."):
                continue
            stat = entry.stat()
            modified = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            entries.append(
                (
                    stat.st_mtime,
                    {
                        "name": entry.name,
                        "size_bytes": stat.st_size,
                        "modified_utc": modified,
                        "path": str(entry.resolve()),
                    },
                )
            )
        entries.sort(key=lambda pair: pair[0], reverse=True)
        result_items[bucket] = [item for _, item in entries[:limit]]

    return {
        "data_dir": str(get_data_dir()),
        "kind": kind,
        "items": result_items,
    }


async def list_interfaces(include_extcap: bool = False) -> list[dict[str, Any]]:
    """List available capture interfaces via dumpcap -D or tshark -D."""
    tool_name = "tshark" if include_extcap else "dumpcap"
    binary = find_binary(tool_name)
    _, stdout, _ = await _run_cmd([binary, "-D"], timeout=15.0)

    interfaces: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        raw = line.strip()
        if not raw:
            continue
        match = _IFACE_RE.match(raw)
        if match:
            interfaces.append(
                {
                    "index": int(match.group(1)),
                    "name": match.group(2),
                    "description": (match.group(3) or "").strip(),
                    "raw": raw,
                }
            )
    return interfaces


async def capture_packets(
    interface: str,
    duration_seconds: int | None = 5,
    packet_count: int | None = None,
    bpf_filter: str | None = None,
    output_path: str | None = None,
    snaplen: int | None = None,
) -> dict[str, Any]:
    """Capture live network packets using dumpcap with mandatory bounds."""
    if duration_seconds is None and packet_count is None:
        raise EngineError("Isi minimal salah satu batas: duration_seconds atau packet_count.")

    dumpcap = find_binary("dumpcap")
    dest = build_pcap_path(output_path, prefix="capture")

    cmd = [dumpcap, "-i", interface, "-w", str(dest)]
    if dest.suffix.lower() == ".pcap":
        cmd.append("-P")
    if duration_seconds is not None:
        cmd.extend(["-a", f"duration:{duration_seconds}"])
    if packet_count is not None:
        cmd.extend(["-c", str(packet_count)])
    if snaplen is not None:
        cmd.extend(["-s", str(snaplen)])
    if bpf_filter:
        cmd.extend(["-f", bpf_filter])

    timeout = float(duration_seconds + 20) if duration_seconds is not None else 120.0
    _, _, stderr = await _run_cmd(cmd, timeout=timeout)

    if not dest.is_file():
        raise EngineError(f"dumpcap selesai tetapi file tidak terbuat: {dest}")

    captured_packets: int | None = None
    match = _CAPTURED_RE.search(stderr)
    if match:
        captured_packets = int(match.group(1))
    else:
        try:
            info = await capture_info(str(dest))
            if isinstance(info.get("number_of_packets"), int):
                captured_packets = info["number_of_packets"]
        except EngineError:
            captured_packets = None

    return {
        "path": str(dest),
        "interface": interface,
        "tool_used": "dumpcap",
        "captured_packets": captured_packets,
        "size_bytes": dest.stat().st_size,
        "bpf_filter": bpf_filter,
        "duration_seconds": duration_seconds,
        "packet_count_limit": packet_count,
    }


async def query_packets(
    pcap_path: str,
    display_filter: str | None = None,
    fields: list[str] | None = None,
    offset: int = 0,
    limit: int = 30,
) -> dict[str, Any]:
    """Read, filter, select fields, and paginate packets with early process termination."""
    pcap = resolve_existing_pcap(pcap_path)
    selected_fields = [f.strip() for f in (fields if fields else list(DEFAULT_FIELDS)) if f.strip()]
    if not selected_fields:
        raise EngineError("Daftar fields tidak boleh kosong.")
    if len(selected_fields) > 25:
        raise EngineError("Maksimal 25 fields per query.")

    tshark = find_binary("tshark")
    cmd = [
        tshark,
        "-r",
        str(pcap),
        "-T",
        "fields",
        "-E",
        "header=n",
        "-E",
        "separator=/t",
        "-E",
        "occurrence=f",
    ]
    if display_filter:
        cmd.extend(["-Y", display_filter])
    for field in selected_fields:
        cmd.extend(["-e", field])

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        limit=STREAM_BUFFER_LIMIT,
        env=_cli_env(),
    )

    assert proc.stdout is not None
    assert proc.stderr is not None

    packets: list[dict[str, str]] = []
    matched = 0
    has_more = False
    stopped_early = False

    try:
        while True:
            raw_line = await asyncio.wait_for(proc.stdout.readline(), timeout=60.0)
            if not raw_line:
                break
            matched += 1
            if matched <= offset:
                continue
            if len(packets) >= limit:
                has_more = True
                stopped_early = True
                break

            decoded = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            parts = decoded.split("\t")
            n_fields = len(selected_fields)
            if len(parts) > n_fields:
                parts = [*parts[: n_fields - 1], "\t".join(parts[n_fields - 1 :])]
            elif len(parts) < n_fields:
                parts.extend([""] * (n_fields - len(parts)))

            packets.append(dict(zip(selected_fields, parts)))
    except asyncio.TimeoutError as exc:
        await _terminate_process(proc)
        raise EngineError("tshark query melewati batas waktu 60s.") from exc
    finally:
        if stopped_early:
            await _terminate_process(proc)

    stderr_text = ""
    if not stopped_early:
        stderr_b = await proc.stderr.read()
        stderr_text = stderr_b.decode("utf-8", errors="replace").strip()
        rc = await proc.wait()
        if rc != 0:
            raise EngineError(f"tshark query gagal ({rc}): {stderr_text or f'exit code {rc}'}")

    return {
        "path": str(pcap),
        "display_filter": display_filter,
        "fields": selected_fields,
        "offset": offset,
        "limit": limit,
        "returned_count": len(packets),
        "has_more": has_more,
        "packets": packets,
    }


async def inspect_frame(
    pcap_path: str,
    frame_number: int,
    mode: str = "tree",
    max_chars: int = 120_000,
) -> dict[str, Any]:
    """Inspect a single packet frame in tree (-V), json (-T json), or hex (-x) mode."""
    if mode not in ALLOWED_DETAIL_MODES:
        raise EngineError(f"Mode inspeksi tidak didukung: {mode}")

    pcap = resolve_existing_pcap(pcap_path)
    tshark = find_binary("tshark")
    cmd = [tshark, "-r", str(pcap), "-Y", f"frame.number == {frame_number}"]

    if mode == "tree":
        cmd.append("-V")
    elif mode == "json":
        cmd.extend(["-T", "json"])
    else:
        cmd.append("-x")

    _, stdout, _ = await _run_cmd(cmd, timeout=60.0)
    content, truncated = _truncate(stdout.strip(), max_chars)

    return {
        "path": str(pcap),
        "frame_number": frame_number,
        "mode": mode,
        "content": content,
        "truncated": truncated,
    }


async def follow_stream(
    pcap_path: str,
    protocol: str = "tcp",
    stream_index: int = 0,
    output_mode: str = "ascii",
    max_chars: int = 30_000,
) -> dict[str, Any]:
    """Reassemble a TCP, UDP, TLS, or HTTP stream conversation."""
    if protocol not in ALLOWED_FOLLOW_PROTOS:
        raise EngineError(f"Protokol stream tidak didukung: {protocol}")
    if output_mode not in ALLOWED_FOLLOW_MODES:
        raise EngineError(f"Mode output stream tidak didukung: {output_mode}")

    pcap = resolve_existing_pcap(pcap_path)
    tshark = find_binary("tshark")
    cmd = [
        tshark,
        "-r",
        str(pcap),
        "-q",
        "-z",
        f"follow,{protocol},{output_mode},{stream_index}",
    ]
    _, stdout, _ = await _run_cmd(cmd, timeout=60.0)
    content, truncated = _truncate(stdout.strip(), max_chars)

    return {
        "path": str(pcap),
        "protocol": protocol,
        "stream_index": stream_index,
        "output_mode": output_mode,
        "content": content,
        "truncated": truncated,
    }


async def protocol_stats(
    pcap_path: str,
    stat_type: str = "io,phs",
    display_filter: str | None = None,
    max_chars: int = 60_000,
) -> dict[str, Any]:
    """Generate tshark -q -z statistics table for a capture file."""
    if stat_type not in ALLOWED_STATS:
        raise EngineError(f"Tipe statistik tidak didukung: {stat_type}")

    pcap = resolve_existing_pcap(pcap_path)
    tshark = find_binary("tshark")
    cmd = [tshark, "-r", str(pcap)]
    if display_filter:
        cmd.extend(["-2", "-R", display_filter])
    cmd.extend(["-q", "-z", stat_type])

    _, stdout, _ = await _run_cmd(cmd, timeout=60.0)
    content, truncated = _truncate(stdout.strip(), max_chars)

    return {
        "path": str(pcap),
        "stat_type": stat_type,
        "display_filter": display_filter,
        "content": content,
        "truncated": truncated,
    }


async def capture_info(pcap_path: str) -> dict[str, Any]:
    """Parse capture file metadata using capinfos -M."""
    pcap = resolve_existing_pcap(pcap_path)
    capinfos = find_binary("capinfos")
    _, stdout, _ = await _run_cmd([capinfos, "-M", str(pcap)], timeout=30.0)

    info: dict[str, Any] = {"path": str(pcap)}
    for line in stdout.splitlines():
        if ":" not in line:
            continue
        raw_key, raw_val = line.split(":", 1)
        key = _normalize_key(raw_key)
        val = raw_val.strip()
        if not key:
            continue
        if key == "number_of_packets":
            cleaned = val.replace(",", "").replace(" ", "")
            info[key] = int(cleaned) if cleaned.isdigit() else val
        else:
            info[key] = val
    return info


async def summarize_pcap(pcap_path: str, preview_limit: int = 15) -> dict[str, Any]:
    """Run capinfos, protocol hierarchy, TCP conversations, and packet preview in parallel."""
    pcap = resolve_existing_pcap(pcap_path)
    info, phs, conv, preview = await asyncio.gather(
        capture_info(str(pcap)),
        protocol_stats(str(pcap), stat_type="io,phs"),
        protocol_stats(str(pcap), stat_type="conv,tcp"),
        query_packets(str(pcap), offset=0, limit=preview_limit),
    )
    return {
        "path": str(pcap),
        "info": info,
        "protocol_hierarchy": phs["content"],
        "tcp_conversations": conv["content"],
        "preview": preview,
    }


async def filter_export(
    pcap_path: str,
    display_filter: str,
    output_path: str | None = None,
    max_packets: int | None = None,
) -> dict[str, Any]:
    """Export packets matching a Wireshark display filter into a new capture file."""
    src = resolve_existing_pcap(pcap_path)
    dest = build_pcap_path(output_path, prefix="filtered")
    if dest == src:
        raise EngineError("File output tidak boleh menimpa file sumber yang sama.")

    tshark = find_binary("tshark")
    tmp_path: Path | None = None
    try:
        if max_packets is not None:
            fd, tmp_name = tempfile.mkstemp(
                prefix=".netcap_tmp_",
                suffix=dest.suffix,
                dir=dest.parent,
            )
            os.close(fd)
            tmp_path = Path(tmp_name)
            await _run_cmd(
                [tshark, "-r", str(src), "-Y", display_filter, "-w", str(tmp_path)],
                timeout=120.0,
            )
            await _run_cmd(
                [tshark, "-r", str(tmp_path), "-c", str(max_packets), "-w", str(dest)],
                timeout=60.0,
            )
        else:
            await _run_cmd(
                [tshark, "-r", str(src), "-Y", display_filter, "-w", str(dest)],
                timeout=120.0,
            )
    finally:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)

    info = await capture_info(str(dest))
    exported_packets = info.get("number_of_packets")

    return {
        "source_path": str(src),
        "output_path": str(dest),
        "display_filter": display_filter,
        "exported_packets": exported_packets,
        "size_bytes": dest.stat().st_size,
        "max_packets": max_packets,
    }


async def security_audit(pcap_path: str, max_items: int = 25) -> dict[str, Any]:
    """Audit a capture for plaintext HTTP, DNS queries, TLS SNI, top sources, and TCP anomalies."""
    pcap = resolve_existing_pcap(pcap_path)
    tshark = find_binary("tshark")

    cmd = [
        tshark,
        "-r",
        str(pcap),
        "-T",
        "fields",
        "-E",
        "header=n",
        "-E",
        "separator=/t",
        "-E",
        "occurrence=f",
    ]
    for field in _AUDIT_FIELDS:
        cmd.extend(["-e", field])

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        limit=STREAM_BUFFER_LIMIT,
        env=_cli_env(),
    )

    assert proc.stdout is not None
    assert proc.stderr is not None

    total_packets = 0
    tcp_rst = 0
    tcp_syn_only = 0
    tcp_retransmissions = 0
    tcp_dup_acks = 0
    tcp_zero_windows = 0
    icmp_packets = 0
    arp_packets = 0
    dns_query_packets = 0
    tls_sni_packets = 0
    plaintext_http_requests = 0

    src_counter: Counter[str] = Counter()
    dns_counter: Counter[str] = Counter()
    sni_counter: Counter[str] = Counter()
    http_samples: list[dict[str, str]] = []

    n_fields = len(_AUDIT_FIELDS)
    try:
        while True:
            raw_line = await asyncio.wait_for(proc.stdout.readline(), timeout=120.0)
            if not raw_line:
                break
            total_packets += 1
            decoded = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            parts = decoded.split("\t")
            if len(parts) > n_fields:
                parts = [*parts[: n_fields - 1], "\t".join(parts[n_fields - 1 :])]
            elif len(parts) < n_fields:
                parts.extend([""] * (n_fields - len(parts)))

            (
                frame_no,
                ip_src,
                ipv6_src,
                dns_qry,
                tls_sni,
                rst_flag,
                syn_flag,
                ack_flag,
                retrans,
                dup_ack,
                zero_win,
                icmp_type,
                arp_op,
                http_method,
                http_host,
                http_uri,
            ) = parts

            src = ip_src or ipv6_src
            if src:
                src_counter[src] += 1
            if dns_qry:
                dns_query_packets += 1
                dns_counter[dns_qry] += 1
            if tls_sni:
                tls_sni_packets += 1
                sni_counter[tls_sni] += 1
            if _is_truthy(rst_flag):
                tcp_rst += 1
            if _is_truthy(syn_flag) and not _is_truthy(ack_flag):
                tcp_syn_only += 1
            if retrans:
                tcp_retransmissions += 1
            if dup_ack:
                tcp_dup_acks += 1
            if zero_win:
                tcp_zero_windows += 1
            if icmp_type:
                icmp_packets += 1
            if arp_op:
                arp_packets += 1
            if http_method:
                plaintext_http_requests += 1
                if len(http_samples) < max_items:
                    http_samples.append(
                        {
                            "frame": frame_no,
                            "host": http_host,
                            "method": http_method,
                            "uri": http_uri,
                        }
                    )
    except asyncio.TimeoutError as exc:
        await _terminate_process(proc)
        raise EngineError("Audit keamanan tshark melewati timeout 120s.") from exc

    stderr_b = await proc.stderr.read()
    stderr_text = stderr_b.decode("utf-8", errors="replace").strip()
    rc = await proc.wait()
    if rc != 0:
        raise EngineError(f"Audit keamanan gagal ({rc}): {stderr_text or f'exit code {rc}'}")

    findings: list[str] = []
    if plaintext_http_requests > 0:
        findings.append(
            f"Terdeteksi {plaintext_http_requests} request HTTP plaintext (tanpa enkripsi TLS)."
        )
    if tcp_retransmissions > 5 or (
        total_packets > 0 and tcp_retransmissions / total_packets > 0.05
    ):
        findings.append(
            f"TCP retransmission tinggi ({tcp_retransmissions} paket); cek kualitas link atau packet loss."
        )
    if tcp_rst > 5:
        findings.append(
            f"Terdeteksi {tcp_rst} paket TCP RST (indikasi koneksi ditolak, timeout, atau port scanning)."
        )
    if tcp_syn_only >= 20 and (total_packets > 0 and tcp_syn_only / total_packets > 0.4):
        findings.append(
            f"Lonjakan TCP SYN tanpa ACK ({tcp_syn_only} paket); periksa kemungkinan scanning atau flood."
        )
    if tcp_zero_windows > 0:
        findings.append(
            f"Terdeteksi {tcp_zero_windows} sinyal TCP Zero Window (indikasi buffer penerima penuh)."
        )
    if not findings:
        findings.append(
            "Tidak ditemukan indikator anomali mencolok pada ambang audit dasar."
        )

    return {
        "path": str(pcap),
        "anomaly_counts": {
            "total_packets": total_packets,
            "tcp_rst": tcp_rst,
            "tcp_syn_only": tcp_syn_only,
            "tcp_retransmissions": tcp_retransmissions,
            "tcp_dup_acks": tcp_dup_acks,
            "tcp_zero_windows": tcp_zero_windows,
            "plaintext_http_requests": plaintext_http_requests,
            "dns_query_packets": dns_query_packets,
            "tls_sni_packets": tls_sni_packets,
            "icmp_packets": icmp_packets,
            "arp_packets": arp_packets,
        },
        "top_sources": [[ip, count] for ip, count in src_counter.most_common(max_items)],
        "dns_queries": [[q, count] for q, count in dns_counter.most_common(max_items)],
        "tls_sni": [[sni, count] for sni, count in sni_counter.most_common(max_items)],
        "http_plaintext": http_samples,
        "findings": findings,
    }