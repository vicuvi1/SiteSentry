"""Reproduce a SiteSentry header-hardening case using a loopback HTTP fixture."""
from __future__ import annotations

import argparse
import contextlib
import io
import tempfile
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from sitesentry import cli, report
from sitesentry.scanner import scan


class Fixture(BaseHTTPRequestHandler):
    stage = "before"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - HTTP handler signature
        pass

    def do_GET(self) -> None:
        body = b"<!doctype html><title>SiteSentry loopback fixture</title>"
        self.send_response_only(200 if self.path == "/" else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if self.stage != "before":
            self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        if self.stage == "new-cookie":
            self.send_header("Set-Cookie", "demo_cookie=example; Path=/; HttpOnly; SameSite=Lax")
        with contextlib.suppress(ConnectionResetError, BrokenPipeError):
            self.end_headers()
            self.wfile.write(body)


def run_gate(url: str, baseline: Path) -> tuple[int, str]:
    stderr = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
        code = cli.main([url, "--baseline", str(baseline), "--fail-on-regression", "--require-baseline-coverage",
                         "--no-dns", "--timeout", "2", "--json", "-"])
    text = stderr.getvalue()
    return code, text[text.index("  Compared with baseline"):].rstrip()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--html", type=Path, help="write a before-and-after HTML report")
    args = parser.parse_args()
    Fixture.stage = "before"
    with (tempfile.TemporaryDirectory() as directory, ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server,
          ThreadPoolExecutor(max_workers=1) as pool):
        url = f"127.0.0.1:{server.server_port}/"
        pool.submit(server.serve_forever)
        try:
            before = scan(url, timeout=2, check_dns=False)
            Fixture.stage = "after"
            after = scan(url, timeout=2, check_dns=False)
            baseline = Path(directory) / "baseline.json"
            baseline.write_text(report.to_json(before), encoding="utf-8")
            okay, improvements = run_gate(url, baseline)
            baseline.write_text(report.to_json(after), encoding="utf-8")
            Fixture.stage = "new-cookie"
            blocked, regression = run_gate(url, baseline)
            with_cookie = scan(url, timeout=2, check_dns=False)
            baseline.write_text(report.to_json(with_cookie), encoding="utf-8")
            Fixture.stage = "after"
            incomplete, coverage = run_gate(url, baseline)
            if (okay, blocked, incomplete) != (0, 1, 2) or "Cookie Secure flag" not in regression:
                raise RuntimeError(f"Unexpected gate results {okay}, {blocked}\n{improvements}\n{regression}")
        finally:
            server.shutdown()
    print(f"Header remediation (exit {okay})\n{improvements}")
    print(f"New cookie issue (exit {blocked})\n{regression}")
    print(f"Changed check coverage (exit {incomplete})\n{coverage}")
    if args.html:
        args.html.write_text(report.to_compare_html(before, after, labels=("Before hardening", "After hardening")), encoding="utf-8")


if __name__ == "__main__":
    main()
