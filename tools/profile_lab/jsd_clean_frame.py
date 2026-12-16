"""Capture a fresh WebKit JSD clean-frame profile for maintenance only.

The command opens no network URL and never reads Cookie values. Production code
has no dependency on this module or Playwright. The resulting headless profile
must always be labelled experimental and is not a stable browser identity.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import tempfile
from typing import Any


COLLECTOR = r"""() => {
  const frame = document.createElement('iframe');
  frame.style = 'display: none';
  frame.tabIndex = -1;
  document.body.appendChild(frame);
  const properties = {};
  const seen = new Set();
  let duplicateCount = 0;
  let readErrorCount = 0;
  let truncatedCount = 0;
  const counts = {window: 0, navigator: 0, document: 0};
  try {
    const w = frame.contentWindow;
    if (!w || !frame.contentDocument) throw new Error('clean iframe unavailable');
    function enumerableChain(object) {
      let names = [];
      for (; object !== null; object = Object.getPrototypeOf(object)) {
        names = names.concat(Object.keys(object));
      }
      return names;
    }
    function slice(text, limit) {
      const high = text.charCodeAt(limit - 1);
      const low = text.charCodeAt(limit);
      return text.slice(0, high >= 55296 && high <= 56319 && low >= 56320 && low <= 57343
        ? limit + 1 : limit);
    }
    function arrayValue(value, limit, depth) {
      if (depth > 64) throw new RangeError('array depth');
      let result = '';
      for (let index = 0; index < value.length; index++) {
        let element = value[index];
        if (element == null) element = '';
        else if (typeof element === 'symbol') throw new TypeError('symbol array');
        else element = w.Array.isArray(element)
          ? arrayValue(element, limit - result.length, depth + 1)[0] : w.String(element);
        if (index !== 0) element = ',' + element;
        if (result.length + element.length > limit) {
          truncatedCount++;
          return [result + slice(element, limit + 1 - result.length), true];
        }
        result += element;
      }
      return [result, false];
    }
    function frameValue(value) {
      if (value === null) return 'null';
      if (value === undefined) return 'undefined';
      if (typeof value === 'symbol') return 'symbol';
      if (w.Array.isArray(value)) return {array: value.map(frameValue)};
      if (typeof value === 'string') return value;
      if (typeof value === 'number') return value;
      if (typeof value === 'boolean') return value;
      return {string: w.String(value)};
    }
    function propertyValue(value) {
      if (value === undefined) return 'undefined';
      if (value === null) return 'null';
      if (typeof value === 'object') {
        try {
          if (w.Promise && value instanceof w.Promise) {
            value.catch(function() {});
            return 'promise';
          }
        } catch (_) {}
      }
      if (w.Array.isArray(value)) {
        const values = [];
        for (const element of value) values.push(frameValue(element));
        arrayValue(value, 4096, 0);
        return {array: values};
      }
      if (value === w.Array) return 'array_constructor';
      if (value === true || value === false) return {boolean: value};
      if (typeof value === 'function') {
        return value instanceof w.Function &&
          w.Function.prototype.toString.call(value).indexOf('[native code]') > 0
          ? 'native_function' : 'function';
      }
      if (typeof value === 'string') {
        if (value.length > 4096) truncatedCount++;
        return {string: value};
      }
      if (typeof value === 'number') return {number: w.String(value)};
      if (typeof value === 'bigint') return 'bigint';
      if (typeof value === 'symbol') return 'symbol';
      return 'object';
    }
    function collect(object, prefix, group) {
      if (object === null || object === undefined) return;
      let names = enumerableChain(object);
      if (w.Object.getOwnPropertyNames) names = names.concat(w.Object.getOwnPropertyNames(object));
      names = w.Array.from && w.Set ? w.Array.from(new w.Set(names)) : [...new Set(names)];
      for (const name of names) {
        const path = prefix + name;
        if (seen.has(path)) { duplicateCount++; continue; }
        seen.add(path);
        counts[group]++;
        if (path === 'd.cookie') {
          properties[path] = {string: ''};
          continue;
        }
        try {
          properties[path] = propertyValue(object[name]);
        } catch (_) {
          properties[path] = 'read_error';
          readErrorCount++;
        }
      }
    }
    collect(w, '', 'window');
    collect(w.clientInformation || w.navigator, 'n.', 'navigator');
    collect(frame.contentDocument, 'd.', 'document');
    return {
      profile: {properties},
      evidence: {
        counts,
        duplicateCount,
        readErrorCount,
        truncatedCount,
        navigatorAlias: !!w.clientInformation,
        frameURL: frame.contentWindow.location.href,
        cookieValueRead: false
      }
    };
  } finally {
    frame.remove();
  }
}"""


def validate_clean_frame(profile: dict[str, Any]) -> dict[str, Any]:
    if set(profile) != {"properties"}:
        raise ValueError("profile must contain only properties")
    properties = profile["properties"]
    if not isinstance(properties, dict) or not properties:
        raise ValueError("properties must be a nonempty object")
    if properties.get("d.cookie") != {"string": ""}:
        raise ValueError("d.cookie must be an empty string placeholder, never a Cookie value")
    counts = {"window": 0, "navigator": 0, "document": 0}
    for path in properties:
        if path.startswith("n."):
            counts["navigator"] += 1
        elif path.startswith("d."):
            counts["document"] += 1
        elif "." not in path:
            counts["window"] += 1
        else:
            raise ValueError("invalid window property path")
    return {
        "property_count": len(properties),
        "counts": counts,
        "webdriver": properties.get("n.webdriver") == {"boolean": True},
        "cookie_value_recorded": False,
    }


def atomic_write_json(output: Path, value: dict[str, Any]) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=output.parent, prefix=".jsd-clean-frame-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, output)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


async def capture(output: Path, evidence_output: Path) -> dict[str, Any]:
    from playwright.async_api import async_playwright

    async with async_playwright() as playwright:
        browser = await playwright.webkit.launch(headless=True)
        try:
            context = await browser.new_context(ignore_https_errors=False, java_script_enabled=True)
            try:
                page = await context.new_page()
                await page.goto("about:blank", wait_until="load")
                captured = await page.evaluate(f"({COLLECTOR})()")
                profile = captured["profile"]
                validation = validate_clean_frame(profile)
                atomic_write_json(output, profile)
                evidence = {
                    "schema": "jsd-clean-frame-evidence/v1",
                    "captured_at": datetime.now(timezone.utc).isoformat(),
                    "engine": "playwright-webkit",
                    "browser_version": browser.version,
                    "mode": "headless",
                    "entry_url": "about:blank",
                    "network_navigation": False,
                    "iframe": captured["evidence"],
                    "validation": validation,
                    "profile_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
                    "production_identity_claim": False,
                    "cookie_policy": "d.cookie was not read; its serialized value is empty",
                }
                atomic_write_json(evidence_output, evidence)
                return evidence
            finally:
                await context.close()
        finally:
            await browser.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args(argv)
    evidence_output = args.evidence or args.output.with_suffix(".evidence.json")
    evidence = asyncio.run(capture(args.output, evidence_output))
    print(json.dumps({
        "status": "CAPTURED",
        "engine": evidence["engine"],
        "browser_version": evidence["browser_version"],
        "property_count": evidence["validation"]["property_count"],
        "webdriver": evidence["validation"]["webdriver"],
        "profile_sha256": evidence["profile_sha256"],
        "network_navigation": False,
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
