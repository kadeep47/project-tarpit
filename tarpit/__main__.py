"""Command line: `tarpit run` and `tarpit build-bomb`."""
import argparse
import asyncio
import logging
import signal
from pathlib import Path

from aiohttp import web

from . import decoys
from .config import Config, load
from .server import Tarpit


async def serve(cfg):
    pit = Tarpit(cfg)
    runners = []
    try:
        for app, host, port in ((pit.app(), cfg.listen_host, cfg.listen_port),
                                (pit.dashboard_app(), cfg.dashboard_host, cfg.dashboard_port)):
            runner = web.AppRunner(app, access_log=None)
            await runner.setup()
            runners.append(runner)
            await web.TCPSite(runner, host, port, backlog=1024, reuse_address=True).start()
        print(f"Tarpit on http://{cfg.listen_host}:{cfg.listen_port} in front of {cfg.upstream}; "
              f"dashboard on http://{cfg.dashboard_host}:{cfg.dashboard_port}", flush=True)
        stop = asyncio.Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            asyncio.get_running_loop().add_signal_handler(sig, stop.set)
        await stop.wait()
    finally:
        pit.cfg.enabled = False  # lets held connections go
        for runner in reversed(runners):
            await runner.cleanup()


def main():
    parser = argparse.ArgumentParser(prog="tarpit")
    parser.add_argument("--config", help="path to a TOML file; see tarpit.example.toml")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="start the proxy")
    run.add_argument("--upstream", help="address of the real app, e.g. http://127.0.0.1:3000")
    bomb = sub.add_parser("build-bomb", help="write the static compression bomb (it is off until bomb = true)")
    bomb.add_argument("--megabytes", type=int, default=1000, choices=range(1, 4001), metavar="1-4000")
    args = parser.parse_args()
    cfg = load(args.config) if args.config else Config()
    if args.command == "build-bomb":
        path = Path(cfg.data_dir, "bomb.gz")
        path.parent.mkdir(parents=True, exist_ok=True)
        decoys.build_bomb(path, args.megabytes)
        print(f"{path}: {path.stat().st_size:,} bytes, unpacks to {args.megabytes} MB")
        return
    if args.upstream:
        cfg.upstream = args.upstream.rstrip("/")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    asyncio.run(serve(cfg))


if __name__ == "__main__":
    main()
