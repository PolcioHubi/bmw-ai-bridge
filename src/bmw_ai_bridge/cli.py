from __future__ import annotations

import argparse
import json
import sys

from .config import load_config
from .doctor import run_doctor, run_setup
from .server import create_server


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    common_cfg = argparse.ArgumentParser(add_help=False)
    common_cfg.add_argument("--config", dest="sub_config", default=argparse.SUPPRESS, help="Optional path to bridge.toml")
    parser = argparse.ArgumentParser(
        prog="bmw-bridge",
        description="bmw-ai-bridge: 100% Native MCP Bridge for BMW E-Sys 25.10 + ISTA+ 4.62.11 + EDIABAS",
    )
    parser.add_argument("--config", default=None, help="Optional path to bridge.toml")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", parents=[common_cfg], help="Check E-Sys, PSdZData, ISTA+, EDIABAS, workers, and disk health")

    sp = sub.add_parser("setup", parents=[common_cfg], help="Configure ISTA programming flags, interface mode, and data_swi junction")
    prog_group = sp.add_mutually_exclusive_group()
    prog_group.add_argument("--enable-programming", action="store_true", default=False)
    prog_group.add_argument("--disable-programming", action="store_true", default=False)
    sp.add_argument("--interface", choices=["ENET", "ICOM", "DCAN"], default=None)
    sp.add_argument("--link-data-swi", action="store_true")

    sub.add_parser("serve", parents=[common_cfg], help="Run the MCP stdio server")

    ui_p = sub.add_parser("ui", parents=[common_cfg], help="Run the local Zero-Write Black & Purple BMW AI Cockpit Web UI (127.0.0.1 only)")
    ui_p.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default: 127.0.0.1)")
    ui_p.add_argument("--port", type=int, default=8765, help="Local HTTP port (default: 8765)")
    ui_p.add_argument("--open", dest="open_browser", action="store_true", help="Automatically open Cockpit in default browser")

    args = parser.parse_args(argv)
    sub_cfg = getattr(args, "sub_config", None)
    if args.config is not None and sub_cfg is not None and str(args.config) != str(sub_cfg):
        err_stream = sys.stderr if args.command == "serve" else sys.stdout
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "ERR_CONFIG_INVALID",
                    "error": f"Conflicting --config arguments provided before and after subcommand: {args.config!r} vs {sub_cfg!r}",
                },
                indent=2,
                ensure_ascii=False,
            ),
            file=err_stream,
        )
        return 1
    eff_config_arg = sub_cfg if sub_cfg is not None else args.config
    if eff_config_arg is not None and not str(eff_config_arg).strip():
        err_stream = sys.stderr if args.command == "serve" else sys.stdout
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "ERR_CONFIG_INVALID",
                    "error": "Explicit --config argument must not be empty or whitespace.",
                },
                indent=2,
                ensure_ascii=False,
            ),
            file=err_stream,
        )
        return 1
    try:
        # `setup` creates the data directories itself, after run_setup has validated the whole request
        cfg = load_config(eff_config_arg, ensure_dirs=(args.command not in ("doctor", "ui", "setup")))
    except Exception as e:
        err_stream = sys.stderr if args.command == "serve" else sys.stdout
        print(json.dumps({"ok": False, "error_code": "ERR_CONFIG_INVALID", "error": str(e)}, indent=2, ensure_ascii=False), file=err_stream)
        return 1

    if args.command == "doctor":
        report = run_doctor(cfg)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report.get("healthy") else 1

    if args.command == "setup":
        prog = True if args.enable_programming else (False if args.disable_programming else None)
        res = run_setup(
            cfg,
            enable_ista_programming=prog,
            interface_mode=args.interface,
            link_data_swi=args.link_data_swi,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.command == "serve":
        mcp = create_server(cfg)
        mcp.run(transport="stdio")
        return 0

    if args.command == "ui":
        from .ui_server import run_ui_server
        try:
            return run_ui_server(cfg, host=args.host, port=args.port, open_browser=bool(args.open_browser))
        except SystemExit as se:
            if se.code in (None, 0):
                return 0
            code = se.code if isinstance(se.code, int) and se.code != 0 else 1
            print(json.dumps({"ok": False, "error_code": "ERR_UI_SERVER", "error": f"UI server exited during startup (code={se.code})"}, indent=2, ensure_ascii=False))
            return code
        except Exception as e:
            print(json.dumps({"ok": False, "error_code": "ERR_UI_SERVER", "error": str(e)}, indent=2, ensure_ascii=False))
            return 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
