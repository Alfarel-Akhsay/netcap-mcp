# netcap-mcp

Modular Python MCP (`stdio` JSON-RPC) server for packet capture, `tshark`/`capinfos` analysis, basic security auditing, Wireshark XWayland GUI automation, and automated Markdown/PDF reporting on Ubuntu Linux.

Built with `mcp` (`MCPServer`, v2.x), Pydantic v2 (`extra="forbid"`), Pillow, and ReportLab.

## Requirements

- Ubuntu 24.04 LTS (Wayland with XWayland active, or X11)
- Python 3.12+ and `uv`
- Wireshark CLI & GUI tools: `dumpcap`, `tshark`, `capinfos`, `wireshark`
- X11 window & screenshot utilities (e.g., ImageMagick `import`, `xdotool`/`wmctrl` depending on desktop setup)
- User added to the `wireshark` group (for non-root live capture via `dumpcap`)

Check readiness at any time:

```bash
bash scripts/check_env.sh
```

## Installation

```bash
git clone https://github.com/Alfarel-Akhsay/netcap-mcp.git
cd netcap-mcp
uv sync
```

## Project Structure

```text
netcap-mcp/
├── pyproject.toml
├── scripts/
│   └── check_env.sh
├── src/netcap_mcp/
│   ├── config.py
│   ├── formatters.py
│   ├── server.py
│   ├── schemas/
│   │   └── inputs.py
│   └── core/
│       ├── packet_engine.py
│       ├── xwayland_gui.py
│       └── reporter.py
├── data/
│   ├── pcaps/
│   ├── shots/
│   └── reports/
└── tests/
    └── test_smoke.py
```

## Environment Variables

| Variable | Description |
| :--- | :--- |
| `NETCAP_DATA_DIR` | Override base directory for `pcaps/`, `shots/`, and `reports/` (defaults to `./data/`). |
| `NETCAP_BIN_DIR` | Optional directory prefix to locate Wireshark CLI/GUI binaries. |
| `NETCAP_SKIP_GUI_TEST` | Set to `1` when running `tests/test_smoke.py` in headless environments without `DISPLAY`. |

## Available Tools (18)

| Category | Tools |
| :--- | :--- |
| Environment & Storage | `netcap_check_env`, `netcap_list_artifacts`, `netcap_list_interfaces` |
| Capture & Analysis | `netcap_sniff`, `netcap_query_packets`, `netcap_inspect_frame`, `netcap_follow_stream`, `netcap_protocol_stats`, `netcap_summarize_pcap`, `netcap_filter_export`, `netcap_security_audit` |
| Wireshark GUI (XWayland) | `netcap_gui_open`, `netcap_gui_windows`, `netcap_gui_snap`, `netcap_gui_capture_view`, `netcap_gui_close`, `netcap_batch_snaps` |
| Reporting | `netcap_export_report` |

All tools support Markdown and JSON outputs (`response_format`) with strict Pydantic v2 input validation.

## MCP Client Configuration

Example `stdio` config for MCP clients using `mcpServers`:

```json
{
  "mcpServers": {
    "netcap-mcp": {
      "command": "/home/akhsay/.local/bin/uv",
      "args": [
        "--directory",
        "/home/akhsay/netcap-mcp",
        "run",
        "python",
        "-m",
        "netcap_mcp.server"
      ],
      "env": {
        "DISPLAY": ":1",
        "QT_QPA_PLATFORM": "xcb"
      }
    }
  }
}
```

> If your capture directory is custom, add `NETCAP_DATA_DIR` inside `env`.

## Running the Smoke Test

Place a small test capture at `data/pcaps/smoke_test.pcapng`, then run:

```bash
uv run python tests/test_smoke.py
```

For headless runs without GUI/XWayland:

```bash
NETCAP_SKIP_GUI_TEST=1 uv run python tests/test_smoke.py
```