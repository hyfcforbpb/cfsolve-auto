import asyncio
import json
import os
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, cast

import cfsolve
from cfsolve import (
    BlockedError,
    Browser,
    CfSolveError,
    ChallengedError,
    Clearance,
    ConfigError,
    FetchedPage,
    NetworkError,
    NotChallengedError,
    Options,
    Outcome,
    Profile,
    RejectedError,
    SinkError,
    UnsupportedError,
    Widget,
)

ROOT = Path(__file__).resolve().parents[3]
PROFILE_PATH = ROOT / "profiles" / "safari-26-ios.json"
ANSWERS_PATH = ROOT / "profiles" / "safari-26-ios" / "answers.json"
CP_ANSWERS_PATH = ROOT / "profiles" / "safari-26-ios" / "challenge-page-answers.json"

MINIMAL_CHALLENGE_HTML = (
    '<!DOCTYPE html><html><head></head><body><script>'
    'window._cf_chl_opt = {cUPMDTk: "/?__cf_chl_rt_tk=abc"};'
    'var a = "/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1?ray=test";'
    '</script></body></html>'
)


class RecordingSink:
    def __init__(self) -> None:
        self.artifacts: list[tuple[str, bytes]] = []
        self.messages: list[str] = []

    def artifact(self, name: str, contents: bytes) -> None:
        self.artifacts.append((name, contents))

    def progress(self, message: str) -> None:
        self.messages.append(message)


class FailingArtifactSink:
    def artifact(self, name: str, contents: bytes) -> None:
        raise RuntimeError(f"disk full writing {name}")

    def progress(self, message: str) -> None:
        pass


class FailingProgressSink:
    def __init__(self) -> None:
        self.calls = 0

    def artifact(self, name: str, contents: bytes) -> None:
        pass

    def progress(self, message: str) -> None:
        self.calls += 1
        raise RuntimeError(f"progress callback failed: {message}")


def start_http_server(status: int, body: str) -> tuple[HTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            encoded = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}/"


class TestCfSolveBinding(unittest.TestCase):
    def test_exports_and_exception_hierarchy(self) -> None:
        for exc in (
            ConfigError,
            NetworkError,
            BlockedError,
            ChallengedError,
            NotChallengedError,
            RejectedError,
            SinkError,
            UnsupportedError,
        ):
            self.assertTrue(issubclass(exc, CfSolveError))
        self.assertIsNotNone(cfsolve.Clearance)
        self.assertIsNotNone(cfsolve.Cookie)
        self.assertIsNotNone(cfsolve.PageDocument)
        self.assertIsNotNone(cfsolve.Outcome)
        self.assertIsNotNone(cfsolve.Profile)
        self.assertIsNotNone(cfsolve.SinkProtocol)

    def test_browser_impersonate_bundled_profiles(self) -> None:
        self.assertIsInstance(Browser.impersonate(), Browser)
        self.assertIsInstance(Browser.impersonate(Profile.SAFARI_26_IOS), Browser)
        for profile in (Profile.CHROME_149_LINUX, "chrome-149-linux"):
            with self.assertRaisesRegex(ConfigError, "recapture this profile with ProfileLab"):
                Browser.impersonate(profile)
        with self.assertRaises(ConfigError):
            Browser.impersonate("unknown-profile")
        with self.assertRaises(ConfigError):
            Browser.impersonate("../safari-26-ios")

    def test_browser_read_and_invalid_path(self) -> None:
        browser = Browser.read(PROFILE_PATH)
        self.assertIsInstance(browser, Browser)
        with self.assertRaises(ConfigError):
            Browser.read(ROOT / "profiles" / "does-not-exist.json")

    def test_browser_from_json_and_invalid_json_raises_config_error(self) -> None:
        fp = json.loads(PROFILE_PATH.read_text(encoding="utf-8"))
        ans = json.loads(ANSWERS_PATH.read_text(encoding="utf-8"))
        cp_ans = json.loads(CP_ANSWERS_PATH.read_text(encoding="utf-8"))
        browser = Browser.from_json(fp, answers=ans, challenge_page_answers=cp_ans)
        self.assertIsInstance(browser, Browser)

        with self.assertRaises(ConfigError):
            Browser.from_json({})
        with self.assertRaises(ConfigError):
            Browser.from_json("{invalid json")
        with self.assertRaises(ConfigError):
            Browser.from_json(fp, answers="{invalid json")
        with self.assertRaises(ConfigError):
            Browser.from_json(fp, challenge_page_answers="{invalid json")

    def test_types_construction_and_trusted_root_variants(self) -> None:
        sink = RecordingSink()
        opts = Options(proxy="socks5h://127.0.0.1:1080", trusted_root=b"pem", sink=sink)
        self.assertEqual(opts.proxy, "socks5h://127.0.0.1:1080")
        self.assertEqual(opts.trusted_root, b"pem")
        self.assertIs(opts.sink, sink)

        opts_bytearray = Options(trusted_root=bytearray(b"abc"))
        self.assertEqual(opts_bytearray.trusted_root, b"abc")
        opts_seq = Options(trusted_root=[65, 66, 67])
        self.assertEqual(opts_seq.trusted_root, b"ABC")

        widget = Widget(sitekey="0x4AAA", action="login", cdata="custom")
        self.assertEqual(widget.sitekey, "0x4AAA")
        self.assertEqual(widget.action, "login")
        self.assertEqual(widget.cdata, "custom")

        fetched = FetchedPage(
            url="https://example.com/",
            status=403,
            html="<html></html>",
            referrer_policy="no-referrer",
            set_cookies=["a=b; Path=/"],
        )
        self.assertEqual(fetched.status, 403)
        self.assertEqual(fetched.set_cookies, ["a=b; Path=/"])

    def test_input_validation_errors(self) -> None:
        browser = Browser.read(PROFILE_PATH)
        with self.assertRaises(ValueError):
            _ = browser.clear("not-a-valid-url")
        with self.assertRaises(ValueError):
            _ = browser.solve_turnstile("https://example.com/", page_source="html")
        with self.assertRaises(ValueError):
            _ = browser.solve_turnstile("https://example.com/", page_source=cast(Any, "unknown"))
        with self.assertRaises(ValueError):
            _ = browser.clear_fetched(
                FetchedPage(url="https://example.com/", status=9999, html="<html></html>")
            )
        with self.assertRaises(ValueError):
            _ = browser.clear_fetched(
                FetchedPage(url="not-a-valid-url", status=403, html="<html></html>")
            )

    def test_async_blank_without_widget_raises_config_error(self) -> None:
        browser = Browser.read(PROFILE_PATH)

        async def run() -> None:
            await browser.solve_turnstile("https://example.com/", page_source="blank")

        with self.assertRaises(ConfigError):
            asyncio.run(run())

    def test_async_clear_fetched_not_challenged(self) -> None:
        browser = Browser.read(PROFILE_PATH)
        page = FetchedPage(url="https://example.com/", status=200, html="<html><body>ok</body></html>")

        async def run() -> None:
            await browser.clear_fetched(page)

        with self.assertRaises(NotChallengedError):
            asyncio.run(run())

    def test_async_html_without_widget_raises_unsupported(self) -> None:
        browser = Browser.read(PROFILE_PATH)

        async def run() -> None:
            await browser.solve_turnstile(
                "https://example.com/",
                page_source="html",
                html="<html><body>no widget</body></html>",
            )

        with self.assertRaises(UnsupportedError):
            asyncio.run(run())

    def test_sink_artifact_exception_raises_sink_error(self) -> None:
        browser = Browser.read(PROFILE_PATH)
        options = Options(sink=FailingArtifactSink())

        async def run() -> None:
            await browser.solve_turnstile(
                "https://example.com/",
                page_source="blank",
                widget=Widget(sitekey="0x4AAAAAA000000000000000"),
                options=options,
            )

        with self.assertRaises(SinkError) as ctx:
            asyncio.run(run())
        self.assertIn("disk full", str(ctx.exception))

    def test_sink_progress_exception_does_not_crash(self) -> None:
        browser = Browser.read(PROFILE_PATH)
        sink = FailingProgressSink()
        options = Options(sink=sink)
        server, url = start_http_server(200, "var x = 1;")
        try:
            page = FetchedPage(url=url, status=403, html=MINIMAL_CHALLENGE_HTML)

            async def run() -> None:
                await browser.clear_fetched(page, options=options)

            with self.assertRaises(CfSolveError) as ctx:
                asyncio.run(run())
            self.assertNotIsInstance(ctx.exception, SinkError)
            self.assertGreater(sink.calls, 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_network_error_on_closed_local_port(self) -> None:
        browser = Browser.read(PROFILE_PATH)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()

        async def run() -> None:
            await browser.solve(f"http://127.0.0.1:{port}/")

        with self.assertRaises(NetworkError):
            asyncio.run(run())

    def test_blocked_error_exposes_status_attribute(self) -> None:
        browser = Browser.read(PROFILE_PATH)
        server, url = start_http_server(403, "<html><body>Access denied</body></html>")
        try:
            async def run() -> None:
                await browser.solve(url)

            with self.assertRaises(BlockedError) as ctx:
                asyncio.run(run())
            self.assertEqual(ctx.exception.status, 403)
        finally:
            server.shutdown()
            server.server_close()

    def test_challenged_error_exposes_status_attribute(self) -> None:
        browser = Browser.read(PROFILE_PATH)
        server, url = start_http_server(403, MINIMAL_CHALLENGE_HTML)
        try:
            async def run() -> None:
                await browser.solve_turnstile(url)

            with self.assertRaises(ChallengedError) as ctx:
                asyncio.run(run())
            self.assertEqual(ctx.exception.status, 403)
        finally:
            server.shutdown()
            server.server_close()

    def test_concurrent_async_operations(self) -> None:
        browser = Browser.read(PROFILE_PATH)

        async def run() -> list[Clearance | BaseException]:
            tasks = [
                browser.clear_fetched(
                    FetchedPage(url=f"https://example.com/{i}", status=200, html="<html></html>")
                )
                for i in range(6)
            ]
            return list(await asyncio.gather(*tasks, return_exceptions=True))

        results = asyncio.run(run())
        self.assertEqual(len(results), 6)
        for item in results:
            self.assertIsInstance(item, NotChallengedError)

    def test_task_cancellation_cancels_promptly(self) -> None:
        browser = Browser.read(PROFILE_PATH)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        accepted: list[socket.socket] = []

        def accept_one() -> None:
            try:
                conn, _ = listener.accept()
                accepted.append(conn)
            except OSError:
                pass

        thread = threading.Thread(target=accept_one, daemon=True)
        thread.start()

        try:
            async def run() -> None:
                fut = browser.solve(f"http://127.0.0.1:{port}/")
                await asyncio.sleep(0.05)
                fut.cancel()
                await fut

            with self.assertRaises(asyncio.CancelledError):
                asyncio.run(run())
        finally:
            thread.join(timeout=0.5)
            for conn in accepted:
                conn.close()
            listener.close()

    @unittest.skipUnless(
        os.environ.get("CFSOLVE_LIVE_TESTS") == "1",
        "set CFSOLVE_LIVE_TESTS=1 to run live network tests",
    )
    def test_live_demo_turnstile(self) -> None:
        browser = Browser.read(PROFILE_PATH)
        sink = RecordingSink()
        options = Options(sink=sink)

        async def run() -> Outcome:
            return await browser.solve("https://demo.turnstile.workers.dev/", options=options)

        outcome = asyncio.run(run())
        self.assertIsInstance(outcome, Outcome)
        self.assertTrue(outcome.is_token)
        self.assertIsNotNone(outcome.token)
        self.assertGreater(len(outcome.token or ""), 20)


if __name__ == "__main__":
    unittest.main()
