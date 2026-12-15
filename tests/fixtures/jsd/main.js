// SYNTHETIC_JSD_FIXTURE: handwritten analysis triggers; no captured or encoded payload.
window._cf_chl_opt = { cv: "b", r: "fixture-ray" };

const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/";

function seedHash() {
  return 2166136261;
}

function maskByte(value) {
  return seedHash() ^ value;
}

function encodePayload(value) {
  const masked = maskByte(value ^ 253);
  return alphabet.charAt(masked % 64);
}

function walk(value, depth, root, output) {
  return output;
}

function collectProfile() {
  const frame = document.createElement("iframe");
  Object.getPrototypeOf(frame);
  Object.getOwnPropertyNames(frame);
  walk(window, 0, "", 0);
  walk(window.navigator, 0, "n.", 0);
  walk(window.document, 0, "d.", 0);
  document.body.removeChild(frame);
  return {};
}

function sendProfile() {
  const xhr = new XMLHttpRequest();
  const url = origin(window.location)
    + "/cdn-cgi/challenge-platform/h/"
    + window._cf_chl_opt.cv
    + "/jsd/oneshot/fixture-build/fixture-version/"
    + window._cf_chl_opt.r;
  xhr.open("POST", url);
  xhr.timeout = 5000;
  const body = { t: 0, lhr: "https://example.test/", api: false, c: true, payload: collectProfile() };
  body.u = "fixture-update";
  body.ut = "fixture-update-token";
  xhr.send(encodePayload(JSON.stringify(body)));
}

function intervalMinimum(value) {
  if (typeof value === "number" && value >= 30) {
    return value;
  }
  return 30;
}

function expired(now, timestamp) {
  return now - timestamp > 3600;
}
