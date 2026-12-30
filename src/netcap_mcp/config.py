"""Central configuration, path helpers, and shared exceptions for netcap-mcp."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import shutil

PROJECT_ROOT = Path(__file__).resolve().parents[2]
STREAM_BUFFER_LIMIT = 4 * 1024 * 1024  # 4 MiB per line

DEFAULT_FIELDS = (
    "frame.number",
    "frame.time_relative",
    "_ws.col.Source",
    "_ws.col.Destination",
    "_ws.col.Protocol",
    "frame.len",
    "_ws.col.Info",
)

ALLOWED_STATS = frozenset(
    {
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
    }
)
ALLOWED_FOLLOW_PROTOS = frozenset({"tcp", "udp", "tls", "http"})
ALLOWED_FOLLOW_MODES = frozenset({"ascii", "hex", "raw"})
ALLOWED_DETAIL_MODES = frozenset({"tree", "json", "hex"})
ALLOWED_WINDOW_MODES = frozenset({"normal", "maximize", "fullscreen"})
ALLOWED_REPORT_FORMATS = frozenset({"markdown", "pdf", "both"})


class NetcapError(RuntimeError):
    """Base error for netcap-mcp operations."""


class EngineError(NetcapError):
    """Raised when packet capture or tshark analysis fails."""


class GuiError(NetcapError):
    """Raised when controlling or capturing the Wireshark XWayland GUI fails."""


class ReportError(NetcapError):
    """Raised when generating Markdown or PDF reports fails."""


def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")[:19]


def get_data_dir() -> Path:
    env_dir = os.environ.get("NETCAP_DATA_DIR", "").strip()
    base = Path(env_dir).expanduser().resolve() if env_dir else PROJECT_ROOT / "data"
    base.mkdir(parents=True, exist_ok=True)
    return base


def get_pcaps_dir() -> Path:
    path = get_data_dir() / "pcaps"
    path.mkdir(parents=True, exist_ok=True)
    return path


def get_shots_dir() -> Path:
    path = get_data_dir() / "shots"
    path.mkdir(parents=True, exist_ok=True)
    return path


def get_reports_dir() -> Path:
    path = get_data_dir() / "reports"
    path.mkdir(parents=True, exist_ok=True)
    return path


def find_binary(name: str) -> str:
    """Locate a Wireshark CLI/GUI binary via NETCAP_BIN_DIR, PATH, or /usr/bin."""
    custom_dir = os.environ.get("NETCAP_BIN_DIR", "").strip()
    if custom_dir:
        candidate = Path(custom_dir).expanduser() / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)

    found = shutil.which(name)
    if found:
        return found

    fallback = Path("/usr/bin") / name
    if fallback.is_file() and os.access(fallback, os.X_OK):
        return str(fallback)

    raise EngineError(
        f"Binary '{name}' tidak ditemukan. Pasang paket Wireshark/tshark atau atur NETCAP_BIN_DIR."
    )


def resolve_existing_pcap(path_str: str) -> Path:
    raw = path_str.strip()
    if not raw:
        raise EngineError("Path file pcap tidak boleh kosong.")

    candidate = Path(raw).expanduser()
    if not candidate.is_absolute() and not candidate.exists():
        in_data = get_pcaps_dir() / raw
        if in_data.exists():
            candidate = in_data

    resolved = candidate.resolve()
    if not resolved.is_file():
        raise EngineError(f"File capture tidak ditemukan: {resolved}")
    return resolved


def resolve_existing_shot(path_str: str) -> Path:
    raw = path_str.strip()
    if not raw:
        raise ReportError("Path screenshot tidak boleh kosong.")

    candidate = Path(raw).expanduser()
    if not candidate.is_absolute() and not candidate.exists():
        in_shots = get_shots_dir() / raw
        if in_shots.exists():
            candidate = in_shots

    resolved = candidate.resolve()
    if not resolved.is_file():
        raise ReportError(f"File screenshot tidak ditemukan: {resolved}")
    return resolved


def build_pcap_path(filename: str | None = None, prefix: str = "capture") -> Path:
    if not filename or not filename.strip():
        return get_pcaps_dir() / f"{prefix}_{_timestamp()}.pcapng"

    raw = filename.strip()
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute() and len(candidate.parts) == 1:
        dest = get_pcaps_dir() / candidate.name
    else:
        dest = candidate.resolve()

    if dest.suffix.lower() not in {".pcapng", ".pcap"}:
        if dest.suffix == "":
            dest = dest.with_suffix(".pcapng")
        else:
            raise EngineError("Ekstensi file capture harus .pcapng atau .pcap.")

    dest.parent.mkdir(parents=True, exist_ok=True)
    return dest


def build_shot_path(filename: str | None = None, prefix: str = "snap") -> Path:
    if not filename or not filename.strip():
        return get_shots_dir() / f"{prefix}_{_timestamp()}.png"

    raw = filename.strip()
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute() and len(candidate.parts) == 1:
        dest = get_shots_dir() / candidate.name
    else:
        dest = candidate.resolve()

    if dest.suffix.lower() != ".png":
        if dest.suffix == "":
            dest = dest.with_suffix(".png")
        else:
            raise GuiError("Ekstensi file screenshot harus .png.")

    dest.parent.mkdir(parents=True, exist_ok=True)
    return dest


def build_report_path(
    filename: str | None = None,
    ext: str = ".md",
    prefix: str = "report",
) -> Path:
    norm_ext = ext if ext.startswith(".") else f".{ext}"
    if not filename or not filename.strip():
        return get_reports_dir() / f"{prefix}_{_timestamp()}{norm_ext}"

    raw = filename.strip()
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute() and len(candidate.parts) == 1:
        dest = get_reports_dir() / candidate.name
    else:
        dest = candidate.resolve()

    if dest.suffix.lower() != norm_ext.lower():
        dest = dest.with_suffix(norm_ext)

    dest.parent.mkdir(parents=True, exist_ok=True)
    return dest