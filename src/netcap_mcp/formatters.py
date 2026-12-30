"""Markdown and JSON output formatters for netcap-mcp tool responses."""

from __future__ import annotations

import json
from typing import Any, Callable


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()


def md_table(headers: list[str], rows: list[list[Any]]) -> str:
    if not rows:
        return "_Tidak ada data._"
    head = "| " + " | ".join(_cell(h) for h in headers) + " |"
    sep = "| " + " | ".join("---" for _ in headers) + " |"
    body = ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    return "\n".join([head, sep, *body])


def format_response(
    data: Any,
    response_format: str,
    md_builder: Callable[[Any], str],
) -> str:
    if response_format == "json":
        return json.dumps(data, indent=2, ensure_ascii=False)
    return md_builder(data)


def md_env(data: dict[str, Any]) -> str:
    tool_rows = [
        [name, "OK" if info["available"] else "MISSING", info["path"] or "-", info["version"] or "-"]
        for name, info in data["tools"].items()
    ]
    dirs_rows = [[k, v] for k, v in data["directories"].items()]
    lines = [
        "### Environment Diagnostic (`netcap-mcp`)",
        f"- **OS:** `{data['platform']}` | **Python:** `{data['python_version']}`",
        f"- **Session:** `{data['session_type']}` | **Desktop:** `{data['desktop']}` | **DISPLAY:** `{data['display'] or '(kosong)'}`",
        f"- **User:** `{data['user']}` | **Grup `wireshark`:** `{data['in_wireshark_group']}`",
        f"- **Status:** CLI siap = `{data['cli_ready']}` | GUI siap = `{data['gui_ready']}`",
        "",
        "#### Binaries & Tools",
        md_table(["Tool", "Status", "Path", "Version"], tool_rows),
        "",
        "#### Data Directories",
        md_table(["Key", "Path"], dirs_rows),
    ]
    if data.get("warnings"):
        lines.append("")
        lines.append("#### Warnings")
        lines.extend(f"- {w}" for w in data["warnings"])
    return "\n".join(lines)


def md_artifacts(data: dict[str, Any]) -> str:
    sections = [f"### Data Artifacts (`{data['data_dir']}`)"]
    for bucket, items in data["items"].items():
        rows = [[i["name"], i["size_bytes"], i["modified_utc"], i["path"]] for i in items]
        sections.append("")
        sections.append(f"#### `{bucket}` ({len(items)})")
        sections.append(md_table(["Name", "Bytes", "Modified (UTC)", "Path"], rows))
    return "\n".join(sections)


def md_interfaces(ifaces: list[dict[str, Any]]) -> str:
    rows = [[i["index"], i["name"], i["description"] or "-"] for i in ifaces]
    return "### Network Interfaces\n\n" + md_table(["Index", "Name", "Description"], rows)


def md_sniff(res: dict[str, Any]) -> str:
    lines = [
        "### Packet Capture Selesai",
        f"- **Path:** `{res['path']}`",
        f"- **Interface:** `{res['interface']}` (`{res['tool_used']}`)",
        f"- **Paket tertangkap:** {res['captured_packets']}",
        f"- **Ukuran file:** {res['size_bytes']} bytes",
    ]
    if res.get("bpf_filter"):
        lines.append(f"- **BPF filter:** `{res['bpf_filter']}`")
    if res.get("duration_seconds") is not None:
        lines.append(f"- **Durasi:** {res['duration_seconds']} detik")
    return "\n".join(lines)


def md_query(res: dict[str, Any]) -> str:
    fields: list[str] = res["fields"]
    rows = [[pkt.get(f, "") for f in fields] for pkt in res["packets"]]
    header = (
        f"### Packets (`{res['path']}`)\n"
        f"- **Filter:** `{res['display_filter'] or '(none)'}` | "
        f"**Offset:** {res['offset']} | **Returned:** {res['returned_count']} | "
        f"**has_more:** `{res['has_more']}`\n"
    )
    return header + "\n" + md_table(fields, rows)


def md_text_section(title: str, res: dict[str, Any], lang: str = "text") -> str:
    meta = [f"### {title}", f"- **Path:** `{res['path']}`"]
    if res.get("truncated"):
        meta.append("- **Catatan:** output dipotong karena melebihi batas karakter.")
    content = res.get("content") or "(kosong)"
    return "\n".join(meta) + f"\n\n```{lang}\n{content}\n```"


def md_summary(res: dict[str, Any]) -> str:
    info_rows = [[k, v] for k, v in res["info"].items() if k != "path"]
    parts = [
        f"### Capture Summary (`{res['path']}`)",
        "",
        "#### File Metadata",
        md_table(["Field", "Value"], info_rows),
        "",
        "#### Protocol Hierarchy (`io,phs`)",
        f"```text\n{res['protocol_hierarchy'] or '(kosong)'}\n```",
        "",
        "#### TCP Conversations (`conv,tcp`)",
        f"```text\n{res['tcp_conversations'] or '(kosong)'}\n```",
        "",
        md_query(res["preview"]),
    ]
    return "\n".join(parts)


def md_filter_export(res: dict[str, Any]) -> str:
    lines = [
        "### Filtered Capture Exported",
        f"- **Source:** `{res['source_path']}`",
        f"- **Output:** `{res['output_path']}`",
        f"- **Display filter:** `{res['display_filter']}`",
        f"- **Exported packets:** {res['exported_packets']}",
        f"- **Size:** {res['size_bytes']} bytes",
    ]
    if res.get("max_packets") is not None:
        lines.append(f"- **Packet cap:** {res['max_packets']}")
    return "\n".join(lines)


def md_security_audit(res: dict[str, Any]) -> str:
    summary = res["anomaly_counts"]
    summary_rows = [[k, v] for k, v in summary.items()]
    talker_rows = [[ip, count] for ip, count in res["top_sources"]]
    dns_rows = [[q, count] for q, count in res["dns_queries"]]
    tls_rows = [[sni, count] for sni, count in res["tls_sni"]]
    http_rows = [
        [item["frame"], item["host"], item["method"], item["uri"]]
        for item in res["http_plaintext"]
    ]
    parts = [
        f"### Security Audit (`{res['path']}`)",
        "",
        "#### Anomaly Counters",
        md_table(["Indicator", "Count"], summary_rows),
        "",
        "#### Top Source IPs",
        md_table(["Source IP", "Packets"], talker_rows),
        "",
        "#### DNS Queries",
        md_table(["Query Name", "Count"], dns_rows),
        "",
        "#### TLS SNI Hostnames",
        md_table(["Server Name", "Count"], tls_rows),
        "",
        "#### Plaintext HTTP Requests",
        md_table(["Frame", "Host", "Method", "URI"], http_rows),
    ]
    if res["findings"]:
        parts.append("")
        parts.append("#### Notable Findings")
        parts.extend(f"- {item}" for item in res["findings"])
    return "\n".join(parts)


def md_gui_windows(windows: list[dict[str, Any]]) -> str:
    rows = [
        [
            w["window_id"],
            w["pid"],
            w["title"],
            f"{w['width']}x{w['height']} @ ({w['x']},{w['y']})",
            w["minimized"],
        ]
        for w in windows
    ]
    return "### Open Wireshark Windows\n\n" + md_table(
        ["Window ID", "PID", "Title", "Geometry", "Minimized"], rows
    )


def md_gui_open(res: dict[str, Any]) -> str:
    w = res["window"]
    return "\n".join(
        [
            "### Wireshark GUI Opened",
            f"- **Window ID:** `{w['window_id']}` (PID `{w['pid']}`)",
            f"- **Title:** {w['title']}",
            f"- **Mode:** `{res['window_mode']}` | **Qt platform:** `{res['qt_platform']}`",
            f"- **File:** `{res['pcap_path'] or '(none)'}`",
            f"- **Filter:** `{res['display_filter'] or '(none)'}` | **Frame:** `{res['frame_number']}`",
        ]
    )


def md_gui_snap(res: dict[str, Any]) -> str:
    return "\n".join(
        [
            "### Screenshot Saved",
            f"- **Path:** `{res['path']}`",
            f"- **Window ID:** `{res['window_id']}` (PID `{res['pid']}`)",
            f"- **Resolution:** {res['width']}x{res['height']} ({res['size_bytes']} bytes)",
            f"- **Method:** `{res['method']}` | **looks_black:** `{res['looks_black']}`",
        ]
    )


def md_gui_capture_view(res: dict[str, Any]) -> str:
    sections = [md_gui_open(res["open"]), "", md_gui_snap(res["screenshot"])]
    if res.get("close"):
        sections.extend(["", md_gui_close(res["close"])])
    return "\n".join(sections)


def md_gui_close(res: dict[str, Any]) -> str:
    rows = [[c["window_id"], c["pid"], c["title"], c["action"]] for c in res["closed"]]
    return (
        f"### Wireshark Windows Closed (`closed_count={res['closed_count']}`, "
        f"`force={res['force']}`)\n\n"
        + md_table(["Window ID", "PID", "Title", "Action"], rows)
    )


def md_batch_snaps(res: dict[str, Any]) -> str:
    rows = [
        [
            item["label"],
            item["display_filter"] or "-",
            item["frame_number"] or "-",
            f"{item['width']}x{item['height']}",
            item["looks_black"],
            item["path"],
        ]
        for item in res["results"]
    ]
    return (
        f"### Batch Screenshots (`{res['pcap_path']}`, count={res['count']})\n\n"
        + md_table(["Label", "Filter", "Frame", "Resolution", "Black?", "Path"], rows)
    )


def md_export_report(res: dict[str, Any]) -> str:
    lines = [
        "### Report Generated",
        f"- **Title:** {res['title']}",
        f"- **Source PCAP:** `{res['pcap_path']}`",
        f"- **Embedded screenshots:** {res['screenshot_count']}",
    ]
    if res.get("markdown_path"):
        lines.append(f"- **Markdown:** `{res['markdown_path']}`")
    if res.get("pdf_path"):
        lines.append(f"- **PDF:** `{res['pdf_path']}`")
    return "\n".join(lines)