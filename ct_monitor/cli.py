from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import threading
from pathlib import Path

from ct_monitor import __version__
from ct_monitor.alerts import build_alert
from ct_monitor.config import ConfigError, load_config
from ct_monitor.matcher import Matcher, defang
from ct_monitor.models import CertRecord
from ct_monitor.monitor import run


def _domains_from_file(path: Path) -> list[str]:
    out: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("{"):
            obj = json.loads(line)
            out.extend(obj.get("domains") or [obj.get("domain", "")])
        else:
            out.append(line)
    return [d for d in out if d]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ct-monitor", description=__doc__ or
                                     "Flag lookalike domains in Certificate Transparency logs.")
    parser.add_argument("-c", "--config", default="config.yaml", help="path to YAML config")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="watch the configured CT source")
    p_run.add_argument("--max-certs", type=int, help="stop after N certificates (for testing)")

    p_check = sub.add_parser("check", help="score domains given on the command line")
    p_check.add_argument("domains", nargs="+")

    p_replay = sub.add_parser("replay", help="score domains from a file (one per line, or JSONL)")
    p_replay.add_argument("file", type=Path)
    p_replay.add_argument("--json", action="store_true", help="print JSON Lines instead of text")

    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config)
    except (OSError, ConfigError) as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else getattr(logging, cfg.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )

    if args.cmd == "run":
        stop = threading.Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: stop.set())
        run(cfg, stop, max_certs=args.max_certs)
        return 0

    matcher = Matcher(cfg.brands, cfg.matching)
    domains = args.domains if args.cmd == "check" else _domains_from_file(args.file)
    hits = 0
    for domain in domains:
        for m in matcher.match(domain):
            hits += 1
            if getattr(args, "json", False):
                print(json.dumps(build_alert(m, CertRecord(domains=(domain,), source="replay")),
                                 ensure_ascii=False))
            else:
                print(f"[{m.score:>3}] {m.brand:<12} {m.technique:<16} {defang(m.domain):<40} {m.detail}"
                      + (f" [{'; '.join(m.reasons)}]" if m.reasons else ""))
    print(f"{hits} match(es) in {len(domains)} domain(s)", file=sys.stderr)
    return 0
