"""MCP stdio server exposing 18 netcap_* tools via MCPServer (mcp 2.x)."""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from netcap_mcp import formatters as fmt
from netcap_mcp.core import packet_engine as pe
from netcap_mcp.core import reporter
from netcap_mcp.core import xwayland_gui as xg
from netcap_mcp.schemas.inputs import (
    ArtifactsInput,
    BatchSnapsInput,
    CheckEnvInput,
    ExportReportInput,
    FilterExportInput,
    GuiCaptureViewInput,
    GuiCloseInput,
    GuiOpenInput,
    GuiSnapInput,
    GuiWindowsInput,
    InspectFrameInput,
    InterfacesInput,
    QueryInput,
    SecurityAuditInput,
    SniffInput,
    StatsInput,
    StreamInput,
    SummaryInput,
)

mcp = MCPServer(
    name="netcap-mcp",
    title="Netcap MCP Server",
    version="0.2.0",
    description=(
        "Modular MCP server for packet capture, tshark/capinfos analysis, "
        "security auditing, Wireshark XWayland GUI automation, and Markdown/PDF reporting."
    ),
    instructions=(
        "Gunakan netcap_check_env bila ingin memastikan kesiapan CLI/GUI Ubuntu. "
        "Untuk analisis file capture gunakan tool read-only (summarize, query, inspect, "
        "follow_stream, protocol_stats, security_audit). Gunakan tool GUI untuk membuka "
        "Wireshark via XWayland dan mengambil screenshot PNG, lalu netcap_export_report "
        "untuk menghasilkan laporan Markdown/PDF di data/reports/."
    ),
    log_level="WARNING",
)


def _ann(
    *,
    read_only: bool,
    destructive: bool = False,
    idempotent: bool = False,
    open_world: bool = False,
) -> ToolAnnotations:
    # Validate via MCP camelCase wire names to remain compatible across SDK releases.
    return ToolAnnotations.model_validate(
        {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": idempotent,
            "openWorldHint": open_world,
        }
    )


@mcp.tool(
    name="netcap_check_env",
    description="Cek kesiapan environment Ubuntu, sesi Wayland/XWayland, grup wireshark, binary CLI/GUI, dan folder data/.",
    annotations=_ann(read_only=True, idempotent=True),
    structured_output=False,
)
async def netcap_check_env(params: CheckEnvInput) -> str:
    data = await pe.check_environment()
    return fmt.format_response(data, params.response_format, fmt.md_env)


@mcp.tool(
    name="netcap_list_artifacts",
    description="Tampilkan daftar file terbaru di folder data/pcaps, data/shots, dan data/reports.",
    annotations=_ann(read_only=True, idempotent=True),
    structured_output=False,
)
async def netcap_list_artifacts(params: ArtifactsInput) -> str:
    data = await pe.list_artifacts(kind=params.kind, limit=params.limit)
    return fmt.format_response(data, params.response_format, fmt.md_artifacts)


@mcp.tool(
    name="netcap_list_interfaces",
    description="Tampilkan daftar network interface yang tersedia untuk capture lewat dumpcap -D (atau tshark -D jika include_extcap=True).",
    annotations=_ann(read_only=True, idempotent=True),
    structured_output=False,
)
async def netcap_list_interfaces(params: InterfacesInput) -> str:
    data = await pe.list_interfaces(include_extcap=params.include_extcap)
    return fmt.format_response(data, params.response_format, fmt.md_interfaces)


@mcp.tool(
    name="netcap_sniff",
    description="Tangkap paket jaringan live menggunakan dumpcap dengan batas durasi dan/atau jumlah paket.",
    annotations=_ann(read_only=False, open_world=True),
    structured_output=False,
)
async def netcap_sniff(params: SniffInput) -> str:
    data = await pe.capture_packets(
        interface=params.interface,
        duration_seconds=params.duration_seconds,
        packet_count=params.packet_count,
        bpf_filter=params.bpf_filter,
        output_path=params.output_path,
        snaplen=params.snaplen,
    )
    return fmt.format_response(data, params.response_format, fmt.md_sniff)


@mcp.tool(
    name="netcap_query_packets",
    description="Saring, pilih kolom, dan paginasi paket dari file .pcap/.pcapng dengan early termination.",
    annotations=_ann(read_only=True, idempotent=True),
    structured_output=False,
)
async def netcap_query_packets(params: QueryInput) -> str:
    data = await pe.query_packets(
        pcap_path=params.pcap_path,
        display_filter=params.display_filter,
        fields=params.fields,
        offset=params.offset,
        limit=params.limit,
    )
    return fmt.format_response(data, params.response_format, fmt.md_query)


@mcp.tool(
    name="netcap_inspect_frame",
    description="Inspeksi satu frame paket secara detail dalam mode tree (-V), json (-T json), atau hex (-x).",
    annotations=_ann(read_only=True, idempotent=True),
    structured_output=False,
)
async def netcap_inspect_frame(params: InspectFrameInput) -> str:
    data = await pe.inspect_frame(
        pcap_path=params.pcap_path,
        frame_number=params.frame_number,
        mode=params.mode,
        max_chars=params.max_chars,
    )
    lang = "json" if params.mode == "json" else "text"
    return fmt.format_response(
        data,
        params.response_format,
        lambda d: fmt.md_text_section(
            f"Frame {params.frame_number} ({params.mode})", d, lang=lang
        ),
    )


@mcp.tool(
    name="netcap_follow_stream",
    description="Rekonstruksi isi percakapan stream TCP, UDP, TLS, atau HTTP berdasarkan stream_index.",
    annotations=_ann(read_only=True, idempotent=True),
    structured_output=False,
)
async def netcap_follow_stream(params: StreamInput) -> str:
    data = await pe.follow_stream(
        pcap_path=params.pcap_path,
        protocol=params.protocol,
        stream_index=params.stream_index,
        output_mode=params.output_mode,
        max_chars=params.max_chars,
    )
    return fmt.format_response(
        data,
        params.response_format,
        lambda d: fmt.md_text_section(
            f"Follow {params.protocol.upper()} Stream #{params.stream_index} ({params.output_mode})",
            d,
            lang="text",
        ),
    )


@mcp.tool(
    name="netcap_protocol_stats",
    description="Jalankan tabel statistik tshark -q -z (io,phs, conv,tcp, endpoints,ip, dns,tree, expert, dll.).",
    annotations=_ann(read_only=True, idempotent=True),
    structured_output=False,
)
async def netcap_protocol_stats(params: StatsInput) -> str:
    data = await pe.protocol_stats(
        pcap_path=params.pcap_path,
        stat_type=params.stat_type,
        display_filter=params.display_filter,
        max_chars=params.max_chars,
    )
    return fmt.format_response(
        data,
        params.response_format,
        lambda d: fmt.md_text_section(f"Statistics ({params.stat_type})", d, lang="text"),
    )


@mcp.tool(
    name="netcap_summarize_pcap",
    description="Ringkas file capture secara paralel: metadata capinfos, io,phs, conv,tcp, dan preview paket awal.",
    annotations=_ann(read_only=True, idempotent=True),
    structured_output=False,
)
async def netcap_summarize_pcap(params: SummaryInput) -> str:
    data = await pe.summarize_pcap(
        pcap_path=params.pcap_path,
        preview_limit=params.preview_limit,
    )
    return fmt.format_response(data, params.response_format, fmt.md_summary)


@mcp.tool(
    name="netcap_filter_export",
    description="Ekspor paket yang cocok dengan display filter Wireshark ke file .pcapng/.pcap baru.",
    annotations=_ann(read_only=False),
    structured_output=False,
)
async def netcap_filter_export(params: FilterExportInput) -> str:
    data = await pe.filter_export(
        pcap_path=params.pcap_path,
        display_filter=params.display_filter,
        output_path=params.output_path,
        max_packets=params.max_packets,
    )
    return fmt.format_response(data, params.response_format, fmt.md_filter_export)


@mcp.tool(
    name="netcap_security_audit",
    description="Audit keamanan capture: TCP RST/SYN/retransmission/dup ACK/zero window, HTTP plaintext, DNS query, TLS SNI, dan top source IP.",
    annotations=_ann(read_only=True, idempotent=True),
    structured_output=False,
)
async def netcap_security_audit(params: SecurityAuditInput) -> str:
    data = await pe.security_audit(
        pcap_path=params.pcap_path,
        max_items=params.max_items,
    )
    return fmt.format_response(data, params.response_format, fmt.md_security_audit)


@mcp.tool(
    name="netcap_gui_open",
    description="Buka Wireshark GUI via XWayland (QT_QPA_PLATFORM=xcb) pada file pcap atau live interface dengan filter/frame opsional.",
    annotations=_ann(read_only=False),
    structured_output=False,
)
async def netcap_gui_open(params: GuiOpenInput) -> str:
    data = await xg.open_gui(
        pcap_path=params.pcap_path,
        display_filter=params.display_filter,
        frame_number=params.frame_number,
        jump_filter=params.jump_filter,
        interface=params.interface,
        bpf_filter=params.bpf_filter,
        start_capture=params.start_capture,
        window_mode=params.window_mode,
        wait_timeout_seconds=params.wait_timeout_seconds,
    )
    return fmt.format_response(data, params.response_format, fmt.md_gui_open)


@mcp.tool(
    name="netcap_gui_windows",
    description="Daftarkan semua jendela Wireshark yang sedang terbuka di X11/XWayland beserta ID, PID, judul, dan geometri.",
    annotations=_ann(read_only=True, idempotent=True),
    structured_output=False,
)
async def netcap_gui_windows(params: GuiWindowsInput) -> str:
    data = await xg.list_windows()
    return fmt.format_response(data, params.response_format, fmt.md_gui_windows)


@mcp.tool(
    name="netcap_gui_snap",
    description="Ambil screenshot PNG dari jendela Wireshark dengan fallback root-crop otomatis bila hasil gelap.",
    annotations=_ann(read_only=False),
    structured_output=False,
)
async def netcap_gui_snap(params: GuiSnapInput) -> str:
    data = await xg.take_screenshot(
        output_path=params.output_path,
        window_id=params.window_id,
        pid=params.pid,
        title_contains=params.title_contains,
        bring_to_front=params.bring_to_front,
        settle_ms=params.settle_ms,
        timeout_seconds=params.timeout_seconds,
    )
    return fmt.format_response(data, params.response_format, fmt.md_gui_snap)


@mcp.tool(
    name="netcap_gui_capture_view",
    description="Buka tampilan Wireshark tertentu, tunggu render, ambil screenshot PNG, dan tutup otomatis bila close_after=True.",
    annotations=_ann(read_only=False),
    structured_output=False,
)
async def netcap_gui_capture_view(params: GuiCaptureViewInput) -> str:
    data = await xg.open_and_screenshot(
        pcap_path=params.pcap_path,
        display_filter=params.display_filter,
        frame_number=params.frame_number,
        jump_filter=params.jump_filter,
        interface=params.interface,
        bpf_filter=params.bpf_filter,
        start_capture=params.start_capture,
        window_mode=params.window_mode,
        output_path=params.output_path,
        settle_ms=params.settle_ms,
        close_after=params.close_after,
        wait_timeout_seconds=params.wait_timeout_seconds,
        screenshot_timeout_seconds=params.screenshot_timeout_seconds,
    )
    return fmt.format_response(data, params.response_format, fmt.md_gui_capture_view)


@mcp.tool(
    name="netcap_gui_close",
    description="Tutup satu jendela Wireshark berdasarkan window_id/pid atau semua jendela (close_all=True).",
    annotations=_ann(read_only=False, destructive=True),
    structured_output=False,
)
async def netcap_gui_close(params: GuiCloseInput) -> str:
    data = await xg.close_gui(
        window_id=params.window_id,
        pid=params.pid,
        close_all=params.close_all,
        force=params.force,
    )
    return fmt.format_response(data, params.response_format, fmt.md_gui_close)


@mcp.tool(
    name="netcap_batch_snaps",
    description="Ambil beberapa screenshot Wireshark berlabel secara berurutan dari satu file capture.",
    annotations=_ann(read_only=False),
    structured_output=False,
)
async def netcap_batch_snaps(params: BatchSnapsInput) -> str:
    data = await xg.batch_screenshots(
        pcap_path=params.pcap_path,
        views=[v.model_dump() for v in params.views],
        window_mode=params.window_mode,
        settle_ms=params.settle_ms,
        close_after=params.close_after,
        wait_timeout_seconds=params.wait_timeout_seconds,
        screenshot_timeout_seconds=params.screenshot_timeout_seconds,
    )
    return fmt.format_response(data, params.response_format, fmt.md_batch_snaps)


@mcp.tool(
    name="netcap_export_report",
    description="Hasilkan laporan analisis jaringan berformat Markdown dan/atau PDF (ReportLab) lengkap dengan audit dan bukti screenshot.",
    annotations=_ann(read_only=False),
    structured_output=False,
)
async def netcap_export_report(params: ExportReportInput) -> str:
    data = await reporter.export_report(
        pcap_path=params.pcap_path,
        title=params.title,
        author=params.author,
        notes=params.notes,
        screenshots=params.screenshots,
        include_audit=params.include_audit,
        output_format=params.output_format,
        output_name=params.output_name,
        preview_limit=params.preview_limit,
    )
    return fmt.format_response(data, params.response_format, fmt.md_export_report)


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()