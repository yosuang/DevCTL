// Opened from the terminal QR fragment (#sc=...&k=...).
// Encrypts the pasted or scanned configuration locally with AES-256-GCM and submits once.

const VERSION = 1;
const SESSION_PREVIEW = "/v1/sessions/preview";
const SESSION_SUBMIT = "/v1/sessions/submit";
const SC_PARAM = "sc";
const KEY_PARAM = "k";
const CAPABILITY_BYTES = 32;
const KEY_BYTES = 32;
const NONCE_BYTES = 12;
const ENVELOPE_NAME = "devctl-pair-v1";
const AEAD_NAME = "aes-256-gcm";
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const LOW_TIME_MS = 60_000;

function setAttr(node, name, value) {
  if (node && typeof node.setAttribute === "function") {
    node.setAttribute(name, value);
  }
}

function utf8(value) {
  const Encoder = globalThis.TextEncoder;
  if (!Encoder) throw new Error("encoder");
  return new Encoder().encode(value);
}

function concat(parts) {
  let length = 0;
  for (const part of parts) length += part.length;
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function encodeB64Url(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i] ?? 0;
    const b = i + 1 < bytes.length ? (bytes[i + 1] ?? 0) : 0;
    const c = i + 2 < bytes.length ? (bytes[i + 2] ?? 0) : 0;
    const triple = (a << 16) | (b << 8) | c;
    out += B64[(triple >> 18) & 63];
    out += B64[(triple >> 12) & 63];
    if (i + 1 < bytes.length) out += B64[(triple >> 6) & 63];
    if (i + 2 < bytes.length) out += B64[triple & 63];
  }
  return out;
}

function decodeB64Url(value) {
  if (value.length === 0 || value.length % 4 === 1) return null;
  const bytes = [];
  let buffer = 0;
  let bits = 0;
  for (const char of value) {
    const index = B64.indexOf(char);
    if (index < 0) return null;
    buffer = (buffer << 6) | index;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }
  return Uint8Array.from(bytes);
}

function cryptoApi() {
  const host = globalThis.crypto;
  if (!host?.subtle || !host.getRandomValues) throw new Error("crypto");
  return {
    subtle: host.subtle,
    getRandomValues: host.getRandomValues.bind(host),
  };
}

export function sessionParamsFromHash(hash) {
  const body = hash.startsWith("#") ? hash.slice(1) : hash;
  let sc = "";
  let k = "";
  for (const part of body.split("&")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const name = part.slice(0, eq);
    const val = part.slice(eq + 1);
    if (name === SC_PARAM) sc = val;
    else if (name === KEY_PARAM) k = val;
  }
  if (!sc || !k) return null;
  const scBytes = decodeB64Url(sc);
  const keyBytes = decodeB64Url(k);
  if (!scBytes || scBytes.length !== CAPABILITY_BYTES || !keyBytes || keyBytes.length !== KEY_BYTES) {
    return null;
  }
  return { sc, scBytes, keyBytes };
}

export async function sealPayload(params, plaintext) {
  const cryptoHost = cryptoApi();
  const plainBytes = utf8(plaintext);
  const nonce = cryptoHost.getRandomValues(new Uint8Array(NONCE_BYTES));
  const sessionHash = new Uint8Array(await cryptoHost.subtle.digest("SHA-256", new Uint8Array(params.scBytes)));
  const aad = concat([utf8(ENVELOPE_NAME), new Uint8Array([0]), sessionHash]);
  try {
    const aesKey = await cryptoHost.subtle.importKey(
      "raw",
      new Uint8Array(params.keyBytes),
      { name: "AES-GCM" },
      false,
      ["encrypt"],
    );
    const ctBuf = await cryptoHost.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
      aesKey,
      plainBytes,
    );
    return JSON.stringify({
      v: VERSION,
      aead: AEAD_NAME,
      nonce: encodeB64Url(nonce),
      ct: encodeB64Url(new Uint8Array(ctBuf)),
    });
  } finally {
    plainBytes.fill(0);
    aad.fill(0);
  }
}

function formatCountdown(ms) {
  const totalSec = Math.max(0, Math.ceil(ms / 1000));
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

function codeDetector() {
  const Ctor = globalThis.BarcodeDetector;
  if (typeof Ctor !== "function") return null;
  try {
    return new Ctor({ formats: ["qr_code"] });
  } catch {
    return null;
  }
}

function qrFn() {
  const value = globalThis.jsQR;
  return typeof value === "function" ? value : null;
}

function makeCanvas() {
  const doc = globalThis.document;
  const node = doc?.createElement?.("canvas");
  if (!node || typeof node !== "object") return null;
  if (typeof node.getContext !== "function") return null;
  return node;
}

function stopVideoStream(video) {
  if (!video) return;
  const stream = video.srcObject;
  if (stream && typeof stream.getTracks === "function") {
    for (const track of stream.getTracks()) {
      track.stop();
    }
  }
  video.srcObject = null;
  if ("hidden" in video) video.hidden = true;
}

function createCameraScanner(video, onText, onError, onStateChange) {
  let timerId = 0;
  let active = false;

  const stop = () => {
    active = false;
    if (timerId) {
      globalThis.clearInterval?.(timerId);
      timerId = 0;
    }
    stopVideoStream(video);
    onStateChange?.(false);
  };

  const start = async () => {
    const detector = codeDetector();
    const decode = qrFn();
    if (!detector && !decode) {
      stop();
      onError("QR scanning is not supported in this browser; paste the configuration instead.");
      return;
    }
    const media = globalThis.navigator?.mediaDevices;
    if (!media?.getUserMedia) {
      stop();
      onError("Camera access is unavailable; paste the configuration instead.");
      return;
    }
    try {
      video.srcObject = await media.getUserMedia({ video: { facingMode: "environment" }, audio: false });
      if ("hidden" in video) video.hidden = false;
      onStateChange?.(true);
      await video.play();
    } catch {
      stop();
      onError("Camera permission was denied; paste the configuration instead.");
      return;
    }
    const every = globalThis.setInterval;
    if (!every) {
      stop();
      return;
    }
    active = true;
    let canvas = null;
    let painter = null;
    let busy = false;
    timerId = every(() => {
      if (!active || busy || video.readyState < 2) return;
      const width = video.videoWidth;
      const height = video.videoHeight;
      if (!width || !height) return;
      if (detector) {
        busy = true;
        void detector.detect(video).then(
          (hits) => {
            busy = false;
            const text = hits[0]?.rawValue;
            if (text && active) {
              stop();
              onText(text);
            }
          },
          () => {
            busy = false;
          },
        );
        return;
      }
      if (!decode) return;
      if (!canvas || !painter) {
        canvas = makeCanvas();
        painter = canvas?.getContext("2d") ?? null;
      }
      if (!canvas || !painter) return;
      canvas.width = width;
      canvas.height = height;
      painter.drawImage(video, 0, 0);
      const frame = painter.getImageData(0, 0, width, height);
      const hit = decode(frame.data, frame.width, frame.height);
      if (hit?.data && active) {
        stop();
        onText(hit.data);
      }
    }, 250);
  };

  return () => {
    if (active) {
      stop();
      return;
    }
    void start();
  };
}

export async function mount(input) {
  const setStatus = (text, tone) => {
    input.status.textContent = text;
    setAttr(input.status, "data-tone", tone);
  };

  const setScanUi = (scanning) => {
    if (input.scannerBox) input.scannerBox.hidden = !scanning;
    if (!scanning && input.camera && "hidden" in input.camera) input.camera.hidden = true;
    setAttr(input.scan, "aria-pressed", scanning ? "true" : "false");
    if (input.scanLabel) input.scanLabel.textContent = scanning ? "Stop scan" : "Scan QR";
  };

  input.submit.disabled = true;
  if (input.scan) input.scan.disabled = true;
  if ("disabled" in input.payload) input.payload.disabled = true;
  if (input.clear) input.clear.hidden = true;
  if (input.sessionBar) input.sessionBar.hidden = true;
  setScanUi(false);
  setAttr(input.card, "data-state", "loading");
  setStatus("Connecting to session...", "info");

  let params = sessionParamsFromHash(input.hash);
  if (!params) {
    setAttr(input.card, "data-state", "invalid");
    setStatus("Open this page from the terminal QR code.", "warning");
    return;
  }

  const preview = await input.post(SESSION_PREVIEW, {
    v: VERSION,
    session_capability: params.sc,
  });
  if (typeof preview.error === "string" || typeof preview.fingerprint !== "string") {
    params.scBytes.fill(0);
    params.keyBytes.fill(0);
    params = null;
    setAttr(input.card, "data-state", "error");
    setStatus(typeof preview.error === "string" ? preview.error : "session_not_found", "error");
    return;
  }

  input.fingerprint.textContent = preview.fingerprint;
  if (input.sessionBar) input.sessionBar.hidden = false;
  if (preview.state !== "active") {
    params.scBytes.fill(0);
    params.keyBytes.fill(0);
    params = null;
    const submitted = preview.state === "submitted";
    setAttr(input.card, "data-state", submitted ? "sent" : "expired");
    setAttr(input.countdownPill, "data-urgency", submitted ? "done" : "expired");
    setStatus(
      submitted ? "Configuration was already submitted." : String(preview.state ?? "expired"),
      submitted ? "success" : "error",
    );
    return;
  }

  let finished = false;
  const remainingInitial = typeof preview.remaining_ms === "number" ? preview.remaining_ms : 300_000;
  const deadline = Date.now() + Math.max(0, remainingInitial);
  const updateUrgency = (ms) => {
    setAttr(input.countdownPill, "data-urgency", ms <= LOW_TIME_MS ? "low" : "normal");
  };
  input.countdown.textContent = formatCountdown(remainingInitial);
  updateUrgency(remainingInitial);
  if ("disabled" in input.payload) input.payload.disabled = false;
  setAttr(input.card, "data-state", "active");
  setStatus("Paste a node URI or Mihomo YAML, or scan a QR code.", "info");
  if (input.scan && input.camera) input.scan.disabled = false;

  let countdownId = 0;
  const every = globalThis.setInterval;
  const clear = globalThis.clearInterval;
  const wipeSecrets = () => {
    input.payload.value = "";
    if ("disabled" in input.payload) input.payload.disabled = true;
    if (input.clear) input.clear.hidden = true;
    if (params) {
      params.scBytes.fill(0);
      params.keyBytes.fill(0);
      params = null;
    }
    stopVideoStream(input.camera);
    setScanUi(false);
    if (countdownId) {
      clear?.(countdownId);
      countdownId = 0;
    }
    input.submit.disabled = true;
    if (input.scan) input.scan.disabled = true;
  };

  if (every) {
    countdownId = every(() => {
      if (finished) return;
      const left = deadline - Date.now();
      input.countdown.textContent = formatCountdown(left);
      if (left <= 0) {
        finished = true;
        wipeSecrets();
        setAttr(input.card, "data-state", "expired");
        setAttr(input.countdownPill, "data-urgency", "expired");
        setStatus("Session expired. Restart devctl proxy start on your computer.", "error");
      } else {
        updateUrgency(left);
      }
    }, 1000);
  }

  const updateSubmitEnabled = () => {
    if (finished || !params) {
      input.submit.disabled = true;
      if (input.clear) input.clear.hidden = true;
      return;
    }
    const hasText = input.payload.value.trim().length > 0;
    input.submit.disabled = !hasText;
    if (input.clear) input.clear.hidden = input.payload.value.length === 0;
  };

  const settle = (done) => {
    input.onSettle?.(done);
  };

  const runSubmit = async () => {
    if (finished || !params) return;
    const text = input.payload.value.trim();
    if (!text) return;
    input.submit.disabled = true;
    if (input.scan) input.scan.disabled = true;
    if (input.clear) input.clear.hidden = true;
    setAttr(input.card, "data-state", "submitting");
    setStatus("Encrypting and sending...", "info");
    try {
      const envelope = await sealPayload(params, text);
      const res = await input.post(SESSION_SUBMIT, {
        v: VERSION,
        session_capability: params.sc,
        envelope,
      });
      if (typeof res.error === "string" || res.state !== "submitted") {
        setStatus(typeof res.error === "string" ? res.error : "bad_request", "error");
        if (res.error === "expired" || res.error === "consumed" || res.error === "conflict") {
          finished = true;
          wipeSecrets();
          setAttr(input.card, "data-state", "expired");
          setAttr(input.countdownPill, "data-urgency", "expired");
        } else {
          setAttr(input.card, "data-state", "active");
          updateSubmitEnabled();
          if (input.scan && input.camera) input.scan.disabled = false;
        }
        return;
      }
      finished = true;
      wipeSecrets();
      input.clearHash?.();
      setAttr(input.card, "data-state", "sent");
      setAttr(input.countdownPill, "data-urgency", "done");
      setStatus("Sent securely. You can close this page.", "success");
    } catch {
      setAttr(input.card, "data-state", "active");
      setStatus("Failed to encrypt or send configuration.", "error");
      updateSubmitEnabled();
      if (input.scan && input.camera) input.scan.disabled = false;
    }
  };

  input.payload.addEventListener("input", updateSubmitEnabled);
  if (input.clear) {
    input.clear.addEventListener("click", () => {
      if (finished || !params) return;
      input.payload.value = "";
      updateSubmitEnabled();
    });
  }
  input.submit.addEventListener("click", () => {
    settle(runSubmit());
  });

  if (input.scan && input.camera) {
    const toggleScan = createCameraScanner(
      input.camera,
      (decodedText) => {
        input.payload.value = decodedText;
        updateSubmitEnabled();
        setStatus("QR scanned. Review and tap Send.", "success");
      },
      (msg) => {
        setStatus(msg, "warning");
      },
      setScanUi,
    );
    input.scan.addEventListener("click", () => {
      if (!finished) toggleScan();
    });
  }
}

function asAttrSink(node) {
  if (!node || typeof node !== "object") return null;
  if (typeof node.setAttribute !== "function") return null;
  return node;
}

function asHiddenBox(node) {
  if (!node || typeof node !== "object" || !("hidden" in node)) return null;
  if (typeof node.hidden !== "boolean") return null;
  return node;
}

function asText(node) {
  if (!node || typeof node !== "object" || !("textContent" in node)) return null;
  return node;
}

function asField(node) {
  if (!node || typeof node !== "object") return null;
  if (typeof node.value !== "string" || typeof node.addEventListener !== "function") return null;
  return node;
}

function asButton(node) {
  if (!node || typeof node !== "object") return null;
  if (typeof node.disabled !== "boolean" || typeof node.addEventListener !== "function") return null;
  return node;
}

function asVideo(node) {
  if (!node || typeof node !== "object") return null;
  if (typeof node.play !== "function") return null;
  if (typeof node.readyState !== "number") return null;
  if (typeof node.videoWidth !== "number" || typeof node.videoHeight !== "number") return null;
  return node;
}

async function postJson(path, body) {
  const fetchFn = globalThis.fetch;
  if (!fetchFn) return {};
  try {
    const response = await fetchFn(path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    const parsed = await response.json();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    return parsed;
  } catch {
    return {};
  }
}

function boot() {
  const doc = globalThis.document;
  if (!doc || typeof doc.getElementById !== "function") return;
  const fingerprint = asText(doc.getElementById("fingerprint"));
  const countdown = asText(doc.getElementById("countdown"));
  const status = asText(doc.getElementById("status"));
  const payload = asField(doc.getElementById("payload"));
  const submit = asButton(doc.getElementById("submit"));
  if (!fingerprint || !countdown || !status || !payload || !submit) return;
  void mount({
    hash: globalThis.location?.hash ?? "",
    fingerprint,
    countdown,
    status,
    payload,
    scan: asButton(doc.getElementById("scan")),
    submit,
    camera: asVideo(doc.getElementById("camera")),
    scannerBox: asHiddenBox(doc.getElementById("scanner-box")),
    scanLabel: asText(doc.getElementById("scan-label")),
    clear: asButton(doc.getElementById("clear")),
    sessionBar: asHiddenBox(doc.getElementById("session-bar")),
    countdownPill: asAttrSink(doc.getElementById("countdown-pill")),
    card: asAttrSink(doc.getElementById("card")),
    post: postJson,
    clearHash: () => {
      globalThis.history?.replaceState?.(null, "", globalThis.location?.pathname ?? "/p");
    },
  });
}

boot();
