import asyncio
from pathlib import Path

from cfsolve import Browser, CfSolveError, FetchedPage, Options, Widget


class ConsoleSink:
    def artifact(self, name: str, contents: bytes) -> None:
        print(f"[artifact] {name}: {len(contents)} bytes")

    def progress(self, message: str) -> None:
        print(f"[progress] {message}")


async def main() -> None:
    profile_path = Path(__file__).resolve().parents[3] / "profiles" / "safari-26-ios.json"
    browser = Browser.read(profile_path)
    options = Options(sink=ConsoleSink())

    try:
        token = await browser.solve_turnstile(
            "https://example.com/login",
            page_source="blank",
            widget=Widget(sitekey="0x4AAAAAA000000000000000", action="login"),
            options=options,
        )
        print("token:", token)
    except CfSolveError as err:
        print(f"solve_turnstile error ({type(err).__name__}): {err}")

    try:
        page = FetchedPage(url="https://example.com/", status=200, html="<html></html>")
        clearance = await browser.clear_fetched(page, options=options)
        print("cf_clearance:", clearance.clearance)
    except CfSolveError as err:
        print(f"clear_fetched error ({type(err).__name__}): {err}")


if __name__ == "__main__":
    asyncio.run(main())
