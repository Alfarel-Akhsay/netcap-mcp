"""End-to-end stdio JSON-RPC smoke test for netcap-mcp (mcp 2.x)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from netcap_mcp.config import get_pcaps_dir, get_reports_dir, get_shots_dir

EXPECTED_TOOLS = {
    "netcap_check_env",
    "netcap_list_artifacts",
    "netcap_list_interfaces",
    "netcap_sniff",
    "netcap_query_packets",
    "netcap_inspect_frame",
    "netcap_follow_stream",
    "netcap_protocol_stats",
    "netcap_summarize_pcap",
    "netcap_filter_export",
    "netcap_security_audit",
    "netcap_gui_open",
    "netcap_gui_windows",
    "netcap_gui_snap",
    "netcap_gui_capture_view",
    "netcap_gui_close",
    "netcap_batch_snaps",
    "netcap_export_report",
}


def _is_error(result: Any) -> bool:
    return bool(getattr(result, "isError", None) or getattr(result, "is_error", False))


def _extract_text(result: Any) -> str:
    parts: list[str] = []
    for block in getattr(result, "content", []):
        txt = getattr(block, "text", None)
        if isinstance(txt, str):
            parts.append(txt)
    return "\n".join(parts)


async def _call_json(
    session: ClientSession,
    tool_name: str,
    params: dict[str, Any],
) -> Any:
    res = await session.call_tool(tool_name, {"params": params})
    text = _extract_text(res)
    assert not _is_error(res), f"Tool '{tool_name}' gagal: {text}"
    return json.loads(text)


async def run_smoke_test() -> None:
    tmp_pcap = get_pcaps_dir() / "smoke_export_tmp.pcapng"
    tmp_shot = get_shots_dir() / "smoke_e2e_tmp.png"
    tmp_md = get_reports_dir() / "smoke_e2e_report_tmp.md"
    tmp_pdf = get_reports_dir() / "smoke_e2e_report_tmp.pdf"

    server_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "netcap_mcp.server"],
        env=os.environ.copy(),
    )

    try:
        async with stdio_client(server_params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools_resp = await session.list_tools()
                tool_names = {t.name for t in tools_resp.tools}
                assert tool_names == EXPECTED_TOOLS, (
                    f"Daftar tool tidak sesuai.\n"
                    f"Kurang: {sorted(EXPECTED_TOOLS - tool_names)}\n"
                    f"Lebih : {sorted(tool_names - EXPECTED_TOOLS)}"
                )
                print(f"[PASS] list_tools: {len(tool_names)} tool netcap_* terdaftar")

                env_data = await _call_json(
                    session, "netcap_check_env", {"response_format": "json"}
                )
                assert env_data["cli_ready"] is True, "CLI belum siap"
                print(
                    f"[PASS] netcap_check_env: cli={env_data['cli_ready']} "
                    f"gui={env_data['gui_ready']} ws_grp={env_data['in_wireshark_group']}"
                )

                art_data = await _call_json(
                    session,
                    "netcap_list_artifacts",
                    {"kind": "pcaps", "limit": 20, "response_format": "json"},
                )
                pcap_names = {item["name"] for item in art_data["items"]["pcaps"]}
                assert "smoke_test.pcapng" in pcap_names, "smoke_test.pcapng tidak ditemukan"
                print(f"[PASS] netcap_list_artifacts: {len(pcap_names)} pcap ditemukan")

                ifaces = await _call_json(
                    session, "netcap_list_interfaces", {"response_format": "json"}
                )
                assert len(ifaces) >= 1, "Tidak ada interface terdeteksi"
                print(f"[PASS] netcap_list_interfaces: {len(ifaces)} interface")

                summary = await _call_json(
                    session,
                    "netcap_summarize_pcap",
                    {
                        "pcap_path": "smoke_test.pcapng",
                        "preview_limit": 5,
                        "response_format": "json",
                    },
                )
                assert summary["info"]["number_of_packets"] == 14
                assert summary["preview"]["returned_count"] == 5
                assert summary["preview"]["has_more"] is True
                print("[PASS] netcap_summarize_pcap: 14 paket, preview 5, has_more=True")

                query = await _call_json(
                    session,
                    "netcap_query_packets",
                    {
                        "pcap_path": "smoke_test.pcapng",
                        "display_filter": "icmp",
                        "limit": 2,
                        "response_format": "json",
                    },
                )
                assert query["returned_count"] == 2 and query["has_more"] is True
                print("[PASS] netcap_query_packets: filter icmp limit=2, has_more=True")

                frame = await _call_json(
                    session,
                    "netcap_inspect_frame",
                    {
                        "pcap_path": "smoke_test.pcapng",
                        "frame_number": 1,
                        "mode": "tree",
                        "response_format": "json",
                    },
                )
                assert "Frame 1" in frame["content"]
                print("[PASS] netcap_inspect_frame: Frame 1 tree mode OK")

                stats = await _call_json(
                    session,
                    "netcap_protocol_stats",
                    {
                        "pcap_path": "smoke_test.pcapng",
                        "stat_type": "io,phs",
                        "response_format": "json",
                    },
                )
                assert "icmp" in stats["content"].lower()
                print("[PASS] netcap_protocol_stats: io,phs OK")

                exported = await _call_json(
                    session,
                    "netcap_filter_export",
                    {
                        "pcap_path": "smoke_test.pcapng",
                        "display_filter": "icmp",
                        "output_path": tmp_pcap.name,
                        "max_packets": 3,
                        "response_format": "json",
                    },
                )
                assert exported["exported_packets"] == 3 and tmp_pcap.is_file()
                print("[PASS] netcap_filter_export: 3 paket ICMP diekspor")

                audit = await _call_json(
                    session,
                    "netcap_security_audit",
                    {"pcap_path": "smoke_test.pcapng", "response_format": "json"},
                )
                assert audit["anomaly_counts"]["total_packets"] == 14
                assert audit["anomaly_counts"]["icmp_packets"] == 6
                print("[PASS] netcap_security_audit: 14 paket, 6 ICMP")

                # Strict Pydantic extra="forbid" verification
                bad_rejected = False
                try:
                    bad_res = await session.call_tool(
                        "netcap_check_env", {"params": {"unknown_field": 1}}
                    )
                    bad_rejected = _is_error(bad_res)
                except Exception:
                    bad_rejected = True
                assert bad_rejected, "Input tidak dikenal seharusnya ditolak"
                print("[PASS] schema validation: extra field ditolak")

                skip_gui = os.environ.get("NETCAP_SKIP_GUI_TEST", "") == "1"
                if not skip_gui and env_data["gui_ready"]:
                    cap = await _call_json(
                        session,
                        "netcap_gui_capture_view",
                        {
                            "pcap_path": "smoke_test.pcapng",
                            "display_filter": "icmp",
                            "output_path": tmp_shot.name,
                            "settle_ms": 1500,
                            "close_after": True,
                            "response_format": "json",
                        },
                    )
                    shot = cap["screenshot"]
                    assert tmp_shot.is_file() and not shot["looks_black"]
                    print(
                        f"[PASS] netcap_gui_capture_view: "
                        f"{shot['width']}x{shot['height']} ({shot['method']})"
                    )

                    rep = await _call_json(
                        session,
                        "netcap_export_report",
                        {
                            "pcap_path": "smoke_test.pcapng",
                            "title": "Netcap E2E Smoke Test Report",
                            "author": "M Alfarel",
                            "notes": "Automated JSON-RPC stdio verification.",
                            "screenshots": [tmp_shot.name],
                            "output_format": "both",
                            "output_name": tmp_md.stem,
                            "response_format": "json",
                        },
                    )
                    assert Path(rep["markdown_path"]).is_file()
                    assert Path(rep["pdf_path"]).is_file()
                    print("[PASS] netcap_export_report: Markdown & PDF terbuat")
                else:
                    print("[SKIP] GUI/report E2E dilewati (DISPLAY kosong atau NETCAP_SKIP_GUI_TEST=1)")
    finally:
        for artifact in (tmp_pcap, tmp_shot, tmp_md, tmp_pdf):
            artifact.unlink(missing_ok=True)

    print("\nALL SMOKE TESTS PASSED!")


if __name__ == "__main__":
    asyncio.run(run_smoke_test())