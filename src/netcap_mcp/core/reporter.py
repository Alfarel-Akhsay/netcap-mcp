"""Markdown and ReportLab PDF report generator for netcap-mcp."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import os
from pathlib import Path
import textwrap
from typing import Any
from xml.sax.saxutils import escape

from PIL import Image as PILImage
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    Image as RLImage,
    KeepTogether,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from netcap_mcp.config import (
    ALLOWED_REPORT_FORMATS,
    EngineError,
    ReportError,
    build_report_path,
    resolve_existing_pcap,
    resolve_existing_shot,
)
from netcap_mcp.core import packet_engine as pe
from netcap_mcp.formatters import md_table


def _wrap_block(text: str, width: int = 96, max_lines: int = 70) -> str:
    wrapped: list[str] = []
    for raw_line in (text or "(kosong)").splitlines():
        if not raw_line:
            wrapped.append("")
            continue
        chunks = textwrap.wrap(
            raw_line,
            width=width,
            replace_whitespace=False,
            drop_whitespace=False,
            break_long_words=True,
        )
        wrapped.extend(chunks if chunks else [""])
    if len(wrapped) > max_lines:
        wrapped = [*wrapped[:max_lines], f"... (dipotong {len(wrapped) - max_lines} baris)"]
    return "\n".join(wrapped)


def _short_cell(value: Any, max_len: int = 160) -> str:
    text = "" if value is None else str(value).replace("\r", " ").replace("\n", " ").replace("\u2192", "->").strip()
    if len(text) > max_len:
        return text[: max_len - 3] + "..."
    return text


def _build_markdown(
    title: str,
    author: str,
    generated_utc: str,
    notes: str | None,
    summary: dict[str, Any],
    audit: dict[str, Any] | None,
    shots: list[Path],
    md_path: Path,
) -> str:
    info_rows = [[k, v] for k, v in summary["info"].items() if k != "path"]
    preview = summary["preview"]
    fields: list[str] = preview["fields"]
    packet_rows = [[pkt.get(f, "") for f in fields] for pkt in preview["packets"]]

    parts = [
        f"# {title}",
        "",
        f"- **Author:** {author}",
        f"- **Generated (UTC):** {generated_utc}",
        f"- **Source PCAP:** `{summary['path']}`",
        "",
    ]

    if notes:
        parts.extend(["## Notes", "", notes.strip(), ""])

    parts.extend(
        [
            "## 1. Capture Metadata",
            "",
            md_table(["Field", "Value"], info_rows),
            "",
            "## 2. Protocol Hierarchy (`io,phs`)",
            "",
            f"```text\n{summary['protocol_hierarchy'] or '(kosong)'}\n```",
            "",
            "## 3. TCP Conversations (`conv,tcp`)",
            "",
            f"```text\n{summary['tcp_conversations'] or '(kosong)'}\n```",
            "",
            f"## 4. Packet Preview (first {preview['returned_count']})",
            "",
            md_table(fields, packet_rows),
            "",
        ]
    )

    if audit is not None:
        anomaly_rows = [[k, v] for k, v in audit["anomaly_counts"].items()]
        top_src_rows = [[ip, cnt] for ip, cnt in audit["top_sources"]]
        dns_rows = [[q, cnt] for q, cnt in audit["dns_queries"]]
        sni_rows = [[sni, cnt] for sni, cnt in audit["tls_sni"]]
        http_rows = [
            [item["frame"], item["host"], item["method"], item["uri"]]
            for item in audit["http_plaintext"]
        ]
        parts.extend(
            [
                "## 5. Security Audit",
                "",
                "### Anomaly Counters",
                "",
                md_table(["Indicator", "Count"], anomaly_rows),
                "",
                "### Notable Findings",
                "",
                *[f"- {f}" for f in audit["findings"]],
                "",
                "### Top Source IPs",
                "",
                md_table(["Source IP", "Packets"], top_src_rows),
                "",
                "### DNS Queries",
                "",
                md_table(["Query Name", "Count"], dns_rows),
                "",
                "### TLS SNI Hostnames",
                "",
                md_table(["Server Name", "Count"], sni_rows),
                "",
                "### Plaintext HTTP Requests",
                "",
                md_table(["Frame", "Host", "Method", "URI"], http_rows),
                "",
            ]
        )

    if shots:
        section_num = 6 if audit is not None else 5
        parts.extend([f"## {section_num}. Wireshark Evidence Screenshots", ""])
        for idx, shot in enumerate(shots, start=1):
            try:
                rel = os.path.relpath(shot, md_path.parent)
            except ValueError:
                rel = str(shot)
            parts.extend([f"### Figure {idx}: `{shot.name}`", "", f"![{shot.name}]({rel})", ""])

    return "\n".join(parts).rstrip() + "\n"


def _styled_table(
    headers: list[str],
    rows: list[list[Any]],
    col_widths: list[float],
    header_style: ParagraphStyle,
    cell_style: ParagraphStyle,
) -> Table:
    data = [[Paragraph(escape(str(h)), header_style) for h in headers]]
    for row in rows:
        data.append([Paragraph(escape(_short_cell(c)), cell_style) for c in row])

    table = Table(data, colWidths=col_widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E3A5F")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    return table


def _build_pdf_sync(
    pdf_path: Path,
    title: str,
    author: str,
    generated_utc: str,
    notes: str | None,
    summary: dict[str, Any],
    audit: dict[str, Any] | None,
    shots: list[Path],
) -> None:
    base_styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "NetcapTitle",
        parent=base_styles["Title"],
        fontSize=18,
        leading=22,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    h1_style = ParagraphStyle(
        "NetcapH1",
        parent=base_styles["Heading2"],
        fontSize=12.5,
        leading=15,
        textColor=colors.HexColor("#1E3A5F"),
        spaceBefore=12,
        spaceAfter=5,
    )
    h2_style = ParagraphStyle(
        "NetcapH2",
        parent=base_styles["Heading3"],
        fontSize=10,
        leading=12.5,
        textColor=colors.HexColor("#334155"),
        spaceBefore=8,
        spaceAfter=3,
    )
    body_style = ParagraphStyle(
        "NetcapBody",
        parent=base_styles["Normal"],
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor("#1E293B"),
    )
    meta_style = ParagraphStyle(
        "NetcapMeta",
        parent=body_style,
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor("#475569"),
    )
    code_style = ParagraphStyle(
        "NetcapCode",
        parent=base_styles["Code"],
        fontName="Courier",
        fontSize=5.8,
        leading=7.6,
        textColor=colors.HexColor("#0F172A"),
        backColor=colors.HexColor("#F1F5F9"),
        borderColor=colors.HexColor("#CBD5E1"),
        borderWidth=0.5,
        borderPadding=5,
    )
    th_style = ParagraphStyle(
        "NetcapTH",
        parent=body_style,
        fontName="Helvetica-Bold",
        fontSize=7.2,
        leading=8.8,
        textColor=colors.white,
    )
    td_style = ParagraphStyle(
        "NetcapTD",
        parent=body_style,
        fontSize=6.8,
        leading=8.4,
        textColor=colors.HexColor("#0F172A"),
    )

    usable_w = A4[0] - 3.2 * cm
    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        leftMargin=1.6 * cm,
        rightMargin=1.6 * cm,
        topMargin=1.6 * cm,
        bottomMargin=1.6 * cm,
        title=title,
        author=author,
    )

    story: list[Any] = [
        Paragraph(escape(title), title_style),
        Paragraph(
            f"<b>Author:</b> {escape(author)} &nbsp;|&nbsp; "
            f"<b>Generated (UTC):</b> {escape(generated_utc)}",
            meta_style,
        ),
        Paragraph(f"<b>Source PCAP:</b> {escape(summary['path'])}", meta_style),
        Spacer(1, 0.25 * cm),
    ]

    if notes:
        story.append(Paragraph("Notes", h1_style))
        for para in notes.strip().splitlines():
            if para.strip():
                story.append(Paragraph(escape(para.strip()), body_style))
                story.append(Spacer(1, 0.1 * cm))

    # 1. Capture Metadata
    story.append(Paragraph("1. Capture Metadata", h1_style))
    info_rows = [[k, v] for k, v in summary["info"].items() if k != "path"]
    if info_rows:
        story.append(
            _styled_table(
                ["Field", "Value"],
                info_rows,
                [usable_w * 0.34, usable_w * 0.66],
                th_style,
                td_style,
            )
        )
    else:
        story.append(Paragraph("Tidak ada metadata capture.", body_style))

    # 2. Protocol Hierarchy
    story.append(Paragraph("2. Protocol Hierarchy (io,phs)", h1_style))
    story.append(Preformatted(_wrap_block(summary["protocol_hierarchy"], width=128), code_style))

    # 3. TCP Conversations
    story.append(Paragraph("3. TCP Conversations (conv,tcp)", h1_style))
    story.append(Preformatted(_wrap_block(summary["tcp_conversations"], width=128), code_style))

    # 4. Packet Preview
    preview = summary["preview"]
    story.append(Paragraph(f"4. Packet Preview (first {preview['returned_count']})", h1_style))
    if preview["packets"]:
        fields = preview["fields"]
        if len(fields) == 7:
            ratios = [0.045, 0.095, 0.135, 0.135, 0.07, 0.055, 0.465]
            col_widths = [usable_w * r for r in ratios]
        else:
            col_widths = [usable_w / len(fields)] * len(fields)
        short_headers = [
            {"frame.number":"#","frame.time_relative":"Time (s)","_ws.col.Protocol":"Proto","frame.len":"Len"}.get(f,f.replace("_ws.col.","")) for f in fields
        ]
        pkt_rows = [[pkt.get(f, "") for f in fields] for pkt in preview["packets"]]
        story.append(_styled_table(short_headers, pkt_rows, col_widths, th_style, td_style))
    else:
        story.append(Paragraph("Tidak ada paket untuk ditampilkan.", body_style))

    # 5. Security Audit
    if audit is not None:
        story.append(Paragraph("5. Security Audit", h1_style))
        anomaly_rows = [[k, v] for k, v in audit["anomaly_counts"].items()]
        story.append(
            _styled_table(
                ["Indicator", "Count"],
                anomaly_rows,
                [usable_w * 0.68, usable_w * 0.32],
                th_style,
                td_style,
            )
        )
        story.append(Paragraph("Notable Findings", h2_style))
        for item in audit["findings"]:
            story.append(Paragraph(f"- {escape(item)}", body_style))

        if audit["top_sources"]:
            story.append(Paragraph("Top Source IPs", h2_style))
            story.append(
                _styled_table(
                    ["Source IP", "Packets"],
                    audit["top_sources"],
                    [usable_w * 0.72, usable_w * 0.28],
                    th_style,
                    td_style,
                )
            )
        if audit["dns_queries"]:
            story.append(Paragraph("DNS Queries", h2_style))
            story.append(
                _styled_table(
                    ["Query Name", "Count"],
                    audit["dns_queries"],
                    [usable_w * 0.80, usable_w * 0.20],
                    th_style,
                    td_style,
                )
            )
        if audit["tls_sni"]:
            story.append(Paragraph("TLS SNI Hostnames", h2_style))
            story.append(
                _styled_table(
                    ["Server Name", "Count"],
                    audit["tls_sni"],
                    [usable_w * 0.80, usable_w * 0.20],
                    th_style,
                    td_style,
                )
            )
        if audit["http_plaintext"]:
            story.append(Paragraph("Plaintext HTTP Requests", h2_style))
            http_rows = [
                [i["frame"], i["host"], i["method"], i["uri"]]
                for i in audit["http_plaintext"]
            ]
            story.append(
                _styled_table(
                    ["Frame", "Host", "Method", "URI"],
                    http_rows,
                    [usable_w * 0.10, usable_w * 0.25, usable_w * 0.12, usable_w * 0.53],
                    th_style,
                    td_style,
                )
            )

    # 6. Screenshots
    if shots:
        section_num = 6 if audit is not None else 5
        story.append(Paragraph(f"{section_num}. Wireshark Evidence Screenshots", h1_style))
        max_w = usable_w
        max_h = 12.2 * cm
        for idx, shot in enumerate(shots, start=1):
            with PILImage.open(shot) as img:
                px_w, px_h = img.size
            if px_w <= 0 or px_h <= 0:
                continue
            scale = min(max_w / px_w, max_h / px_h)
            draw_w = px_w * scale
            draw_h = px_h * scale
            block = [
                Paragraph(f"Figure {idx}: {escape(shot.name)} ({px_w}x{px_h})", h2_style),
                RLImage(str(shot), width=draw_w, height=draw_h),
                Spacer(1, 0.25 * cm),
            ]
            story.append(KeepTogether(block))

    doc.build(story)


async def export_report(
    pcap_path: str,
    title: str = "Network Packet Analysis Report",
    author: str = "Analyst",
    notes: str | None = None,
    screenshots: list[str] | None = None,
    include_audit: bool = True,
    output_format: str = "both",
    output_name: str | None = None,
    preview_limit: int = 20,
) -> dict[str, Any]:
    """Generate Markdown and/or PDF analysis reports backed by packet_engine data."""
    if output_format not in ALLOWED_REPORT_FORMATS:
        raise ReportError(f"output_format tidak valid: {output_format}")

    try:
        resolved_pcap = str(resolve_existing_pcap(pcap_path))
    except EngineError as exc:
        raise ReportError(str(exc)) from exc

    resolved_shots = [resolve_existing_shot(s) for s in (screenshots or [])]
    generated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    if include_audit:
        summary, audit = await asyncio.gather(
            pe.summarize_pcap(resolved_pcap, preview_limit=preview_limit),
            pe.security_audit(resolved_pcap),
        )
    else:
        summary = await pe.summarize_pcap(resolved_pcap, preview_limit=preview_limit)
        audit = None

    base_name = output_name.strip() if output_name and output_name.strip() else None
    if not base_name:
        base_name = f"report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"

    md_path_str: str | None = None
    pdf_path_str: str | None = None

    if output_format in {"markdown", "both"}:
        md_dest = build_report_path(base_name, ext=".md")
        md_text = _build_markdown(
            title=title,
            author=author,
            generated_utc=generated_utc,
            notes=notes,
            summary=summary,
            audit=audit,
            shots=resolved_shots,
            md_path=md_dest,
        )
        await asyncio.to_thread(md_dest.write_text, md_text, encoding="utf-8")
        md_path_str = str(md_dest)

    if output_format in {"pdf", "both"}:
        pdf_dest = build_report_path(base_name, ext=".pdf")
        try:
            await asyncio.to_thread(
                _build_pdf_sync,
                pdf_dest,
                title,
                author,
                generated_utc,
                notes,
                summary,
                audit,
                resolved_shots,
            )
        except Exception as exc:
            raise ReportError(f"Gagal membuat PDF: {exc}") from exc
        pdf_path_str = str(pdf_dest)

    return {
        "title": title,
        "author": author,
        "generated_utc": generated_utc,
        "pcap_path": resolved_pcap,
        "include_audit": include_audit,
        "output_format": output_format,
        "screenshot_count": len(resolved_shots),
        "screenshots": [str(s) for s in resolved_shots],
        "markdown_path": md_path_str,
        "pdf_path": pdf_path_str,
    }