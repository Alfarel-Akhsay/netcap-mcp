"""Strict Pydantic v2 input schemas for all 18 netcap-mcp tools."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ResponseFormat = Literal["markdown", "json"]
StatType = Literal[
    "io,phs",
    "conv,tcp",
    "conv,udp",
    "conv,ip",
    "conv,eth",
    "endpoints,ip",
    "endpoints,tcp",
    "endpoints,udp",
    "http,tree",
    "dns,tree",
    "expert",
    "io,stat,1",
]
WindowMode = Literal["normal", "maximize", "fullscreen"]
ArtifactKind = Literal["all", "pcaps", "shots", "reports"]
ReportOutputFormat = Literal["markdown", "pdf", "both"]


class StrictInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class CheckEnvInput(StrictInput):
    response_format: ResponseFormat = Field(default="markdown")


class ArtifactsInput(StrictInput):
    kind: ArtifactKind = Field(
        default="all",
        description="Jenis file di folder data/: 'all', 'pcaps', 'shots', atau 'reports'.",
    )
    limit: int = Field(default=50, ge=1, le=200)
    response_format: ResponseFormat = Field(default="markdown")


class InterfacesInput(StrictInput):
    include_extcap: bool = Field(
        default=False,
        description="Pakai tshark -D agar interface extcap ikut terdaftar.",
    )
    response_format: ResponseFormat = Field(default="markdown")


class SniffInput(StrictInput):
    interface: str = Field(
        min_length=1,
        description="Nama atau nomor interface (mis. 'wlp4s0', 'lo', 'any').",
    )
    duration_seconds: int | None = Field(
        default=5,
        ge=1,
        le=300,
        description="Durasi capture dalam detik (1-300).",
    )
    packet_count: int | None = Field(
        default=None,
        ge=1,
        le=100_000,
        description="Batas jumlah paket (1-100000).",
    )
    bpf_filter: str | None = Field(
        default=None,
        description="Filter BPF opsional (mis. 'icmp', 'tcp port 80').",
    )
    output_path: str | None = Field(
        default=None,
        description="Nama file (disimpan di data/pcaps/) atau path lengkap .pcapng/.pcap.",
    )
    snaplen: int | None = Field(default=None, ge=64, le=262_144)
    response_format: ResponseFormat = Field(default="markdown")


class QueryInput(StrictInput):
    pcap_path: str = Field(
        min_length=1,
        description="Path file .pcap/.pcapng atau nama file di data/pcaps/.",
    )
    display_filter: str | None = Field(default=None)
    fields: list[str] | None = Field(default=None, max_length=25)
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=30, ge=1, le=200)
    response_format: ResponseFormat = Field(default="markdown")


class InspectFrameInput(StrictInput):
    pcap_path: str = Field(min_length=1)
    frame_number: int = Field(ge=1)
    mode: Literal["tree", "json", "hex"] = Field(default="tree")
    max_chars: int = Field(default=120_000, ge=100, le=500_000)
    response_format: ResponseFormat = Field(default="markdown")


class StreamInput(StrictInput):
    pcap_path: str = Field(min_length=1)
    protocol: Literal["tcp", "udp", "tls", "http"] = Field(default="tcp")
    stream_index: int = Field(default=0, ge=0)
    output_mode: Literal["ascii", "hex", "raw"] = Field(default="ascii")
    max_chars: int = Field(default=30_000, ge=100, le=300_000)
    response_format: ResponseFormat = Field(default="markdown")


class StatsInput(StrictInput):
    pcap_path: str = Field(min_length=1)
    stat_type: StatType = Field(default="io,phs")
    display_filter: str | None = Field(default=None)
    max_chars: int = Field(default=60_000, ge=100, le=300_000)
    response_format: ResponseFormat = Field(default="markdown")


class SummaryInput(StrictInput):
    pcap_path: str = Field(min_length=1)
    preview_limit: int = Field(default=15, ge=1, le=200)
    response_format: ResponseFormat = Field(default="markdown")


class FilterExportInput(StrictInput):
    pcap_path: str = Field(min_length=1)
    display_filter: str = Field(
        min_length=1,
        description="Display filter Wireshark untuk menyaring paket ke file baru.",
    )
    output_path: str | None = Field(
        default=None,
        description="Nama file output (data/pcaps/) atau path lengkap .pcapng/.pcap.",
    )
    max_packets: int | None = Field(default=None, ge=1, le=500_000)
    response_format: ResponseFormat = Field(default="markdown")


class SecurityAuditInput(StrictInput):
    pcap_path: str = Field(min_length=1)
    max_items: int = Field(default=25, ge=5, le=100)
    response_format: ResponseFormat = Field(default="markdown")


class GuiOpenInput(StrictInput):
    pcap_path: str | None = Field(default=None)
    display_filter: str | None = Field(default=None)
    frame_number: int | None = Field(default=None, ge=1)
    jump_filter: str | None = Field(default=None)
    interface: str | None = Field(default=None)
    bpf_filter: str | None = Field(default=None)
    start_capture: bool = Field(default=False)
    window_mode: WindowMode = Field(default="maximize")
    wait_timeout_seconds: float = Field(default=15.0, ge=2.0, le=60.0)
    response_format: ResponseFormat = Field(default="markdown")


class GuiWindowsInput(StrictInput):
    response_format: ResponseFormat = Field(default="markdown")


class GuiSnapInput(StrictInput):
    output_path: str | None = Field(default=None)
    window_id: str | None = Field(default=None)
    pid: int | None = Field(default=None, ge=1)
    title_contains: str | None = Field(default=None)
    bring_to_front: bool = Field(default=True)
    settle_ms: int = Field(default=400, ge=0, le=15_000)
    timeout_seconds: float = Field(default=15.0, ge=2.0, le=60.0)
    response_format: ResponseFormat = Field(default="markdown")


class GuiCaptureViewInput(StrictInput):
    pcap_path: str | None = Field(default=None)
    display_filter: str | None = Field(default=None)
    frame_number: int | None = Field(default=None, ge=1)
    jump_filter: str | None = Field(default=None)
    interface: str | None = Field(default=None)
    bpf_filter: str | None = Field(default=None)
    start_capture: bool = Field(default=False)
    window_mode: WindowMode = Field(default="maximize")
    output_path: str | None = Field(default=None)
    settle_ms: int = Field(default=1200, ge=0, le=15_000)
    close_after: bool = Field(default=False)
    wait_timeout_seconds: float = Field(default=15.0, ge=2.0, le=60.0)
    screenshot_timeout_seconds: float = Field(default=15.0, ge=2.0, le=60.0)
    response_format: ResponseFormat = Field(default="markdown")


class GuiCloseInput(StrictInput):
    window_id: str | None = Field(default=None)
    pid: int | None = Field(default=None, ge=1)
    close_all: bool = Field(default=False)
    force: bool = Field(default=False)
    response_format: ResponseFormat = Field(default="markdown")


class SnapViewSpec(StrictInput):
    label: str = Field(
        min_length=1,
        max_length=60,
        description="Label singkat tampilan (dipakai untuk penamaan file PNG).",
    )
    display_filter: str | None = Field(default=None)
    frame_number: int | None = Field(default=None, ge=1)
    jump_filter: str | None = Field(default=None)
    output_path: str | None = Field(default=None)


class BatchSnapsInput(StrictInput):
    pcap_path: str = Field(min_length=1)
    views: list[SnapViewSpec] = Field(min_length=1, max_length=10)
    window_mode: WindowMode = Field(default="maximize")
    settle_ms: int = Field(default=1200, ge=0, le=15_000)
    close_after: bool = Field(default=True)
    wait_timeout_seconds: float = Field(default=15.0, ge=2.0, le=60.0)
    screenshot_timeout_seconds: float = Field(default=15.0, ge=2.0, le=60.0)
    response_format: ResponseFormat = Field(default="markdown")


class ExportReportInput(StrictInput):
    pcap_path: str = Field(min_length=1)
    title: str = Field(default="Network Packet Analysis Report", min_length=1, max_length=120)
    author: str = Field(default="Analyst", min_length=1, max_length=80)
    notes: str | None = Field(default=None, max_length=5000)
    screenshots: list[str] | None = Field(
        default=None,
        max_length=12,
        description="Daftar path PNG (atau nama file di data/shots/) untuk disisipkan.",
    )
    include_audit: bool = Field(default=True)
    output_format: ReportOutputFormat = Field(default="both")
    output_name: str | None = Field(
        default=None,
        description="Nama dasar file laporan tanpa ekstensi (disimpan di data/reports/).",
    )
    preview_limit: int = Field(default=20, ge=1, le=100)
    response_format: ResponseFormat = Field(default="markdown")