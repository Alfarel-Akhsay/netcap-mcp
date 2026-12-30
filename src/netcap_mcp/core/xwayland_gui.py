"""Wireshark GUI automation and PNG screenshot engine for Ubuntu X11/XWayland."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import signal
import subprocess
from typing import Any

from PIL import Image, ImageStat

from netcap_mcp.config import (
    ALLOWED_WINDOW_MODES,
    EngineError,
    GuiError,
    build_shot_path,
    find_binary,
    resolve_existing_pcap,
)

_ABS_X_RE = re.compile(r"Absolute upper-left X:\s*(-?\d+)")
_ABS_Y_RE = re.compile(r"Absolute upper-left Y:\s*(-?\d+)")
_WIDTH_RE = re.compile(r"Width:\s*(\d+)")
_HEIGHT_RE = re.compile(r"Height:\s*(\d+)")
_MAP_STATE_RE = re.compile(r"Map State:\s*(\S+)")
_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _gui_env() -> dict[str, str]:
    env = os.environ.copy()
    env.setdefault("QT_QPA_PLATFORM", "xcb")
    return env


def _require_display() -> str:
    display = os.environ.get("DISPLAY", "").strip()
    if not display:
        raise GuiError(
            "Variabel DISPLAY kosong. Pastikan dijalankan dari sesi desktop X11/Wayland."
        )
    return display


def _win_id_int(win_id: str) -> int | None:
    try:
        return int(win_id.strip(), 16)
    except ValueError:
        return None


def _slugify(label: str) -> str:
    cleaned = _SLUG_RE.sub("_", label.strip().lower()).strip("_")
    return cleaned[:40] or "view"


def _run_tool_sync(
    args: list[str],
    timeout: float = 10.0,
    check: bool = True,
) -> tuple[int, str, str]:
    try:
        res = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_gui_env(),
            check=False,
        )
    except FileNotFoundError as exc:
        raise GuiError(f"Tool GUI tidak ditemukan: {args[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise GuiError(f"Command GUI '{Path(args[0]).name}' timeout setelah {timeout}s.") from exc
    except OSError as exc:
        raise GuiError(f"Gagal menjalankan '{args[0]}': {exc}") from exc

    if check and res.returncode != 0:
        detail = res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}"
        raise GuiError(f"'{Path(args[0]).name}' gagal ({res.returncode}): {detail}")

    return res.returncode, res.stdout, res.stderr


def _proc_is_wireshark(pid: int) -> bool:
    if pid <= 0:
        return False
    comm_path = Path(f"/proc/{pid}/comm")
    try:
        comm = comm_path.read_text(encoding="utf-8", errors="ignore").strip().lower()
        if "wireshark" in comm:
            return True
    except OSError:
        return False

    cmdline_path = Path(f"/proc/{pid}/cmdline")
    try:
        cmdline = cmdline_path.read_bytes().decode("utf-8", errors="ignore").lower()
        return "wireshark" in cmdline
    except OSError:
        return False


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _xprop_check(xprop_bin: str, win_id: str) -> tuple[bool, bool]:
    """Return (is_wireshark_wm_class, is_minimized)."""
    rc, out, _ = _run_tool_sync(
        [xprop_bin, "-id", win_id, "WM_CLASS", "_NET_WM_STATE"],
        timeout=3.0,
        check=False,
    )
    if rc != 0:
        return False, False
    is_ws = False
    minimized = False
    for line in out.splitlines():
        if line.startswith("WM_CLASS") and "wireshark" in line.lower():
            is_ws = True
        elif line.startswith("_NET_WM_STATE") and "_NET_WM_STATE_HIDDEN" in line:
            minimized = True
    return is_ws, minimized


def _xwininfo_geometry(xwininfo_bin: str, win_id: str) -> dict[str, Any]:
    rc, out, _ = _run_tool_sync([xwininfo_bin, "-id", win_id], timeout=3.0, check=False)
    if rc != 0:
        return {}
    data: dict[str, Any] = {}
    if m := _ABS_X_RE.search(out):
        data["x"] = int(m.group(1))
    if m := _ABS_Y_RE.search(out):
        data["y"] = int(m.group(1))
    if m := _WIDTH_RE.search(out):
        data["width"] = int(m.group(1))
    if m := _HEIGHT_RE.search(out):
        data["height"] = int(m.group(1))
    if m := _MAP_STATE_RE.search(out):
        data["map_state"] = m.group(1)
    return data


def _list_windows_sync() -> list[dict[str, Any]]:
    _require_display()
    try:
        wmctrl = find_binary("wmctrl")
        xwininfo = find_binary("xwininfo")
    except EngineError as exc:
        raise GuiError(str(exc)) from exc

    try:
        xprop: str | None = find_binary("xprop")
    except EngineError:
        xprop = None

    rc, stdout, stderr = _run_tool_sync([wmctrl, "-lpG"], timeout=5.0, check=False)
    if rc != 0:
        raise GuiError(f"wmctrl -lpG gagal ({rc}): {stderr.strip() or stdout.strip()}")

    windows: list[dict[str, Any]] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 8)
        if len(parts) < 8:
            continue

        win_id = parts[0].lower()
        try:
            pid = int(parts[2])
            x = int(parts[3])
            y = int(parts[4])
            width = int(parts[5])
            height = int(parts[6])
        except ValueError:
            continue
        title = parts[8].strip() if len(parts) >= 9 else ""

        is_ws = _proc_is_wireshark(pid) or ("wireshark" in title.lower())
        minimized = False
        if xprop:
            ws_class, is_hidden = _xprop_check(xprop, win_id)
            is_ws = is_ws or ws_class
            minimized = is_hidden

        if not is_ws:
            continue

        geom = _xwininfo_geometry(xwininfo, win_id)
        x = int(geom.get("x", x))
        y = int(geom.get("y", y))
        width = int(geom.get("width", width))
        height = int(geom.get("height", height))
        if geom.get("map_state") == "IsUnMapped":
            minimized = True

        windows.append(
            {
                "window_id": win_id,
                "pid": pid,
                "title": title,
                "x": x,
                "y": y,
                "width": width,
                "height": height,
                "minimized": minimized,
            }
        )

    return windows


def _select_window(
    windows: list[dict[str, Any]],
    window_id: str | None = None,
    pid: int | None = None,
    title_contains: str | None = None,
) -> dict[str, Any]:
    if not windows:
        raise GuiError("Tidak ada jendela Wireshark yang sedang terbuka.")

    candidates = windows
    if window_id:
        target_int = _win_id_int(window_id)
        if target_int is None:
            raise GuiError(f"window_id tidak valid: {window_id}")
        candidates = [w for w in candidates if _win_id_int(w["window_id"]) == target_int]
    if pid is not None:
        candidates = [w for w in candidates if w["pid"] == pid]
    if title_contains:
        needle = title_contains.strip().lower()
        candidates = [w for w in candidates if needle in w["title"].lower()]

    if not candidates:
        raise GuiError(
            "Tidak ditemukan jendela Wireshark yang cocok dengan filter "
            f"(window_id={window_id}, pid={pid}, title_contains={title_contains})."
        )
    return candidates[-1]


def _apply_window_mode(wmctrl: str, win_id: str, mode: str) -> None:
    _run_tool_sync([wmctrl, "-i", "-r", win_id, "-b", "remove,hidden"], timeout=3.0, check=False)
    if mode == "maximize":
        _run_tool_sync(
            [wmctrl, "-i", "-r", win_id, "-b", "add,maximized_vert,maximized_horz"],
            timeout=3.0,
            check=False,
        )
    elif mode == "fullscreen":
        _run_tool_sync(
            [wmctrl, "-i", "-r", win_id, "-b", "add,fullscreen"],
            timeout=3.0,
            check=False,
        )
    else:
        _run_tool_sync(
            [wmctrl, "-i", "-r", win_id, "-b", "remove,fullscreen,maximized_vert,maximized_horz"],
            timeout=3.0,
            check=False,
        )
    _run_tool_sync([wmctrl, "-i", "-a", win_id], timeout=3.0, check=False)


def _inspect_png(path: Path) -> tuple[int, int, bool]:
    with Image.open(path) as img:
        width, height = img.size
        gray = img.convert("L")
        stat = ImageStat.Stat(gray)
        mean_luma = float(stat.mean[0]) if stat.mean else 0.0
        max_luma = int(stat.extrema[0][1]) if stat.extrema else 0
        looks_black = mean_luma < 5.0 and max_luma < 25
    return width, height, looks_black


async def list_windows() -> list[dict[str, Any]]:
    """Return open Wireshark windows visible through X11/XWayland."""
    return await asyncio.to_thread(_list_windows_sync)


async def open_gui(
    pcap_path: str | None = None,
    display_filter: str | None = None,
    frame_number: int | None = None,
    jump_filter: str | None = None,
    interface: str | None = None,
    bpf_filter: str | None = None,
    start_capture: bool = False,
    window_mode: str = "maximize",
    wait_timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    """Launch Wireshark under XWayland (QT_QPA_PLATFORM=xcb) and wait for its window."""
    _require_display()
    if window_mode not in ALLOWED_WINDOW_MODES:
        raise GuiError(f"window_mode tidak valid: {window_mode}")
    if start_capture and not interface:
        raise GuiError("Isi parameter 'interface' jika start_capture=True.")
    if pcap_path and interface:
        raise GuiError("Gunakan salah satu: pcap_path atau interface, jangan keduanya.")

    try:
        wireshark_bin = find_binary("wireshark")
        wmctrl_bin = find_binary("wmctrl")
    except EngineError as exc:
        raise GuiError(str(exc)) from exc

    resolved_pcap: str | None = None
    cmd = [wireshark_bin]
    if pcap_path:
        try:
            resolved_pcap = str(resolve_existing_pcap(pcap_path))
        except EngineError as exc:
            raise GuiError(str(exc)) from exc
        cmd.extend(["-r", resolved_pcap])
    if display_filter:
        cmd.extend(["-Y", display_filter])
    if frame_number is not None:
        cmd.extend(["-g", str(frame_number)])
    if jump_filter:
        cmd.extend(["-J", jump_filter])
    if interface:
        cmd.extend(["-i", interface])
    if bpf_filter:
        cmd.extend(["-f", bpf_filter])
    if start_capture:
        cmd.append("-k")

    before_ids = {
        _win_id_int(w["window_id"]) for w in await list_windows() if _win_id_int(w["window_id"]) is not None
    }

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=_gui_env(),
            start_new_session=True,
        )
    except OSError as exc:
        raise GuiError(f"Gagal membuka Wireshark GUI: {exc}") from exc

    loop = asyncio.get_running_loop()
    deadline = loop.time() + wait_timeout_seconds
    found_window: dict[str, Any] | None = None

    while loop.time() < deadline:
        windows = await list_windows()
        pid_matches = [w for w in windows if w["pid"] == proc.pid]
        if pid_matches:
            found_window = pid_matches[-1]
            break

        new_matches = [
            w for w in windows if _win_id_int(w["window_id"]) not in before_ids
        ]
        if new_matches:
            found_window = new_matches[-1]
            break

        exit_code = proc.poll()
        if exit_code is not None and exit_code != 0:
            raise GuiError(f"Proses Wireshark keluar lebih awal dengan exit code {exit_code}.")

        await asyncio.sleep(0.25)

    if not found_window:
        raise GuiError(
            f"Jendela Wireshark tidak terdeteksi dalam {wait_timeout_seconds}s "
            f"(DISPLAY={os.environ.get('DISPLAY', '')})."
        )

    await asyncio.to_thread(_apply_window_mode, wmctrl_bin, found_window["window_id"], window_mode)
    await asyncio.sleep(0.35)

    refreshed = await list_windows()
    try:
        found_window = _select_window(refreshed, window_id=found_window["window_id"])
    except GuiError:
        pass

    return {
        "window": found_window,
        "window_mode": window_mode,
        "qt_platform": _gui_env().get("QT_QPA_PLATFORM", "xcb"),
        "pcap_path": resolved_pcap,
        "display_filter": display_filter,
        "frame_number": frame_number,
        "jump_filter": jump_filter,
        "interface": interface,
        "start_capture": start_capture,
    }


async def take_screenshot(
    output_path: str | None = None,
    window_id: str | None = None,
    pid: int | None = None,
    title_contains: str | None = None,
    bring_to_front: bool = True,
    settle_ms: int = 400,
    timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    """Capture a Wireshark window to PNG with automatic root-crop fallback if black."""
    _require_display()
    try:
        import_bin = find_binary("import")
        wmctrl_bin = find_binary("wmctrl")
        xwininfo_bin = find_binary("xwininfo")
    except EngineError as exc:
        raise GuiError(str(exc)) from exc

    windows = await list_windows()
    target = _select_window(
        windows,
        window_id=window_id,
        pid=pid,
        title_contains=title_contains,
    )

    if bring_to_front:
        await asyncio.to_thread(
            _run_tool_sync,
            [wmctrl_bin, "-i", "-r", target["window_id"], "-b", "remove,hidden"],
            3.0,
            False,
        )
        await asyncio.to_thread(
            _run_tool_sync,
            [wmctrl_bin, "-i", "-a", target["window_id"]],
            3.0,
            False,
        )

    if settle_ms > 0:
        await asyncio.sleep(settle_ms / 1000.0)

    geom = await asyncio.to_thread(_xwininfo_geometry, xwininfo_bin, target["window_id"])
    win_x = int(geom.get("x", target["x"]))
    win_y = int(geom.get("y", target["y"]))
    win_w = int(geom.get("width", target["width"]))
    win_h = int(geom.get("height", target["height"]))

    dest = build_shot_path(output_path, prefix="snap")
    method = "import_window"
    width = height = 0
    looks_black = True
    primary_ok = False
    primary_err = ""

    rc, out, err = await asyncio.to_thread(
        _run_tool_sync,
        [import_bin, "-window", target["window_id"], str(dest)],
        timeout_seconds,
        False,
    )
    if rc == 0 and dest.is_file() and dest.stat().st_size > 0:
        try:
            width, height, looks_black = await asyncio.to_thread(_inspect_png, dest)
            primary_ok = True
        except OSError as exc:
            primary_err = str(exc)
    else:
        primary_err = err.strip() or out.strip() or f"exit code {rc}"

    if (not primary_ok or looks_black) and win_w > 0 and win_h > 0:
        fallback_path = dest.with_name(f".{dest.stem}_crop_tmp{dest.suffix}")
        crop_spec = f"{win_w}x{win_h}+{max(win_x, 0)}+{max(win_y, 0)}"
        frc, fout, ferr = await asyncio.to_thread(
            _run_tool_sync,
            [import_bin, "-window", "root", "-crop", crop_spec, "+repage", str(fallback_path)],
            timeout_seconds,
            False,
        )
        if frc == 0 and fallback_path.is_file() and fallback_path.stat().st_size > 0:
            try:
                fw, fh, f_black = await asyncio.to_thread(_inspect_png, fallback_path)
                if not primary_ok or not f_black:
                    fallback_path.replace(dest)
                    width, height, looks_black = fw, fh, f_black
                    method = "import_root_crop"
                    primary_ok = True
                else:
                    fallback_path.unlink(missing_ok=True)
            except OSError:
                fallback_path.unlink(missing_ok=True)
        else:
            fallback_path.unlink(missing_ok=True)
            if not primary_ok:
                primary_err = f"{primary_err} | fallback: {ferr.strip() or fout.strip() or frc}"

    if not primary_ok or not dest.is_file():
        raise GuiError(f"Gagal mengambil screenshot Wireshark: {primary_err}")

    return {
        "path": str(dest),
        "window_id": target["window_id"],
        "pid": target["pid"],
        "title": target["title"],
        "width": width,
        "height": height,
        "size_bytes": dest.stat().st_size,
        "method": method,
        "looks_black": looks_black,
    }


async def close_gui(
    window_id: str | None = None,
    pid: int | None = None,
    close_all: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Close one Wireshark window or all open Wireshark windows."""
    if not close_all and not window_id and pid is None:
        raise GuiError("Isi window_id, pid, atau set close_all=True.")

    try:
        wmctrl_bin = find_binary("wmctrl")
    except EngineError as exc:
        raise GuiError(str(exc)) from exc

    windows = await list_windows()
    if close_all:
        targets = windows
    else:
        targets = []
        target_int = _win_id_int(window_id) if window_id else None
        if window_id and target_int is None:
            raise GuiError(f"window_id tidak valid: {window_id}")
        for w in windows:
            if target_int is not None and _win_id_int(w["window_id"]) != target_int:
                continue
            if pid is not None and w["pid"] != pid:
                continue
            targets.append(w)

    closed: list[dict[str, Any]] = []
    for w in targets:
        wid = w["window_id"]
        wpid = w["pid"]
        action = "wmctrl_close"

        await asyncio.to_thread(_run_tool_sync, [wmctrl_bin, "-i", "-c", wid], 3.0, False)

        # Wait briefly for graceful shutdown.
        still_open = True
        for _ in range(10):
            await asyncio.sleep(0.25)
            current = await list_windows()
            if not any(_win_id_int(c["window_id"]) == _win_id_int(wid) for c in current):
                still_open = False
                break

        if still_open and force and wpid > 0 and wpid != os.getpid():
            action = "sigterm"
            try:
                os.kill(wpid, signal.SIGTERM)
            except ProcessLookupError:
                still_open = False
            if still_open:
                await asyncio.sleep(0.6)
                if _pid_alive(wpid):
                    action = "sigkill"
                    try:
                        os.kill(wpid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        elif still_open:
            action = "close_requested_still_open"

        closed.append(
            {
                "window_id": wid,
                "pid": wpid,
                "title": w["title"],
                "action": action,
            }
        )

    return {
        "closed_count": len(closed),
        "force": force,
        "closed": closed,
    }


async def open_and_screenshot(
    pcap_path: str | None = None,
    display_filter: str | None = None,
    frame_number: int | None = None,
    jump_filter: str | None = None,
    interface: str | None = None,
    bpf_filter: str | None = None,
    start_capture: bool = False,
    window_mode: str = "maximize",
    output_path: str | None = None,
    settle_ms: int = 1200,
    close_after: bool = False,
    wait_timeout_seconds: float = 15.0,
    screenshot_timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    """Open Wireshark at a target view, take a PNG screenshot, and optionally close it."""
    opened = await open_gui(
        pcap_path=pcap_path,
        display_filter=display_filter,
        frame_number=frame_number,
        jump_filter=jump_filter,
        interface=interface,
        bpf_filter=bpf_filter,
        start_capture=start_capture,
        window_mode=window_mode,
        wait_timeout_seconds=wait_timeout_seconds,
    )
    win = opened["window"]

    close_result: dict[str, Any] | None = None
    try:
        shot = await take_screenshot(
            output_path=output_path,
            window_id=win["window_id"],
            bring_to_front=True,
            settle_ms=settle_ms,
            timeout_seconds=screenshot_timeout_seconds,
        )
    finally:
        if close_after:
            close_result = await close_gui(window_id=win["window_id"], force=True)

    payload: dict[str, Any] = {
        "open": opened,
        "screenshot": shot,
    }
    if close_result is not None:
        payload["close"] = close_result
    return payload


async def batch_screenshots(
    pcap_path: str,
    views: list[dict[str, Any]],
    window_mode: str = "maximize",
    settle_ms: int = 1200,
    close_after: bool = True,
    wait_timeout_seconds: float = 15.0,
    screenshot_timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    """Capture multiple labeled Wireshark views from one PCAP sequentially."""
    try:
        resolved_pcap = str(resolve_existing_pcap(pcap_path))
    except EngineError as exc:
        raise GuiError(str(exc)) from exc

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    results: list[dict[str, Any]] = []

    for idx, spec in enumerate(views, start=1):
        label = str(spec["label"])
        output_path = spec.get("output_path")
        if not output_path:
            output_path = f"batch_{idx:02d}_{_slugify(label)}_{stamp}.png"

        try:
            capture = await open_and_screenshot(
                pcap_path=resolved_pcap,
                display_filter=spec.get("display_filter"),
                frame_number=spec.get("frame_number"),
                jump_filter=spec.get("jump_filter"),
                window_mode=window_mode,
                output_path=output_path,
                settle_ms=settle_ms,
                close_after=close_after,
                wait_timeout_seconds=wait_timeout_seconds,
                screenshot_timeout_seconds=screenshot_timeout_seconds,
            )
        except GuiError as exc:
            raise GuiError(f"Batch view #{idx} ('{label}') gagal: {exc}") from exc

        shot = capture["screenshot"]
        results.append(
            {
                "index": idx,
                "label": label,
                "display_filter": spec.get("display_filter"),
                "frame_number": spec.get("frame_number"),
                "jump_filter": spec.get("jump_filter"),
                "path": shot["path"],
                "width": shot["width"],
                "height": shot["height"],
                "size_bytes": shot["size_bytes"],
                "method": shot["method"],
                "looks_black": shot["looks_black"],
            }
        )

    return {
        "pcap_path": resolved_pcap,
        "count": len(results),
        "close_after": close_after,
        "results": results,
    }