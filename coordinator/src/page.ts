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

export type PagePost = (path: string, body: Record<string, unknown>) => Promise<Record<string, unknown>>;

export type StatusTone = "info" | "success" | "warning" | "error";

export interface AttrSink {
  setAttribute?(name: string, value: string): void;
}

export interface HiddenBox {
  hidden: boolean;
}

export interface TextSink {
  textContent: string | null;
  setAttribute?(name: string, value: string): void;
}

export interface PayloadField {
  value: string;
  disabled?: boolean;
  addEventListener(type: string, listener: () => void): void;
}

export interface ActionButton {
  disabled: boolean;
  hidden?: boolean;
  textContent?: string | null;
  setAttribute?(name: string, value: string): void;
  addEventListener(type: string, listener: () => void): void;
}

interface MediaTrack {
  stop(): void;
}

interface MediaStreamLike {
  getTracks?: () => MediaTrack[];
}

export interface VideoBox {
  srcObject: unknown;
  hidden?: boolean;
  play(): Promise<void>;
  readyState: number;
  videoWidth: number;
  videoHeight: number;
}

interface Frame {
  data: Uint8Array;
  width: number;
  height: number;
}

interface Painter {
  drawImage(source: VideoBox, dx: number, dy: number): void;
  getImageData(sx: number, sy: number, sw: number, sh: number): Frame;
}

interface CanvasBox {
  width: number;
  height: number;
  getContext(kind: "2d"): Painter | null;
}

interface CodeHit {
  rawValue?: string;
}

interface CodeDetector {
  detect(source: VideoBox): Promise<CodeHit[]>;
}

type QrFn = (data: Uint8Array, width: number, height: number) => { data: string } | null;

interface SubtleCryptoLike {
  digest(algorithm: "SHA-256", data: Uint8Array): Promise<ArrayBuffer>;
  importKey(
    format: "raw",
    keyData: Uint8Array,
    algorithm: { name: "AES-GCM" },
    extractable: boolean,
    keyUsages: ("encrypt")[],
  ): Promise<unknown>;
  encrypt(
    algorithm: { name: "AES-GCM"; iv: Uint8Array; additionalData: Uint8Array; tagLength: number },
    key: unknown,
    data: Uint8Array,
  ): Promise<ArrayBuffer>;
}

export interface SessionParams {
  sc: string;
  scBytes: Uint8Array;
  keyBytes: Uint8Array;
}

export interface PageMount {
  hash: string;
  fingerprint: TextSink;
  countdown: TextSink;
  status: TextSink;
  payload: PayloadField;
  scan: ActionButton | null;
  submit: ActionButton;
  camera: VideoBox | null;
  scannerBox?: HiddenBox | null;
  scanLabel?: TextSink | null;
  clear?: ActionButton | null;
  sessionBar?: HiddenBox | null;
  countdownPill?: AttrSink | null;
  card?: AttrSink | null;
  post: PagePost;
  clearHash?: () => void;
  onSettle?: (done: Promise<void>) => void;
}

function setAttr(node: AttrSink | null | undefined, name: string, value: string): void {
  if (node && typeof node.setAttribute === "function") {
    node.setAttribute(name, value);
  }
}

function utf8(value: string): Uint8Array {
  const Encoder = (globalThis as { TextEncoder?: new () => { encode(text: string): Uint8Array } }).TextEncoder;
  if (!Encoder) throw new Error("encoder");
  return new Encoder().encode(value);
}

function concat(parts: Uint8Array[]): Uint8Array {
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

function encodeB64Url(bytes: Uint8Array): string {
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

function decodeB64Url(value: string): Uint8Array | null {
  if (value.length === 0 || value.length % 4 === 1) return null;
  const bytes: number[] = [];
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

function cryptoApi(): { subtle: SubtleCryptoLike; getRandomValues(arr: Uint8Array): Uint8Array } {
  const host = (globalThis as {
    crypto?: { subtle?: SubtleCryptoLike; getRandomValues?: (arr: Uint8Array) => Uint8Array };
  }).crypto;
  if (!host?.subtle || !host.getRandomValues) throw new Error("crypto");
  return {
    subtle: host.subtle,
    getRandomValues: host.getRandomValues.bind(host),
  };
}

export function sessionParamsFromHash(hash: string): SessionParams | null {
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

export async function sealPayload(params: SessionParams, plaintext: string): Promise<string> {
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

function formatCountdown(ms: number): string {
  const totalSec = Math.max(0, Math.ceil(ms / 1000));
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

function codeDetector(): CodeDetector | null {
  const Ctor = (globalThis as { BarcodeDetector?: new (options: { formats: string[] }) => CodeDetector })
    .BarcodeDetector;
  if (typeof Ctor !== "function") return null;
  try {
    return new Ctor({ formats: ["qr_code"] });
  } catch {
    return null;
  }
}

function qrFn(): QrFn | null {
  const value = (globalThis as { jsQR?: QrFn }).jsQR;
  return typeof value === "function" ? value : null;
}

function makeCanvas(): CanvasBox | null {
  const doc = (globalThis as { document?: { createElement?: (tag: string) => unknown } }).document;
  const node = doc?.createElement?.("canvas");
  if (!node || typeof node !== "object") return null;
  const box = node as { getContext?: (kind: "2d") => Painter | null; width?: number; height?: number };
  if (typeof box.getContext !== "function") return null;
  return box as CanvasBox;
}

function stopVideoStream(video: VideoBox | null): void {
  if (!video) return;
  const stream = video.srcObject as MediaStreamLike | null;
  if (stream && typeof stream.getTracks === "function") {
    for (const track of stream.getTracks()) {
      track.stop();
    }
  }
  video.srcObject = null;
  if ("hidden" in video) video.hidden = true;
}

function createCameraScanner(
  video: VideoBox,
  onText: (text: string) => void,
  onError: (msg: string) => void,
  onStateChange?: (scanning: boolean) => void,
): () => void {
  let timerId = 0;
  let active = false;

  const stop = (): void => {
    active = false;
    if (timerId) {
      const clear = (globalThis as { clearInterval?: (id: number) => void }).clearInterval;
      clear?.(timerId);
      timerId = 0;
    }
    stopVideoStream(video);
    onStateChange?.(false);
  };

  const start = async (): Promise<void> => {
    const detector = codeDetector();
    const decode = qrFn();
    if (!detector && !decode) {
      stop();
      onError("QR scanning is not supported in this browser; paste the configuration instead.");
      return;
    }
    const media = (globalThis as {
      navigator?: {
        mediaDevices?: {
          getUserMedia?: (constraints: { video: { facingMode: string }; audio: false }) => Promise<unknown>;
        };
      };
    }).navigator?.mediaDevices;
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
    const every = (globalThis as { setInterval?: (fn: () => void, ms: number) => number }).setInterval;
    if (!every) {
      stop();
      return;
    }
    active = true;
    let canvas: CanvasBox | null = null;
    let painter: Painter | null = null;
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

export async function mount(input: PageMount): Promise<void> {
  const setStatus = (text: string, tone: StatusTone): void => {
    input.status.textContent = text;
    setAttr(input.status, "data-tone", tone);
  };

  const setScanUi = (scanning: boolean): void => {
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
  const updateUrgency = (ms: number): void => {
    setAttr(input.countdownPill, "data-urgency", ms <= LOW_TIME_MS ? "low" : "normal");
  };
  input.countdown.textContent = formatCountdown(remainingInitial);
  updateUrgency(remainingInitial);
  if ("disabled" in input.payload) input.payload.disabled = false;
  setAttr(input.card, "data-state", "active");
  setStatus("Paste a node URI or Mihomo YAML, or scan a QR code.", "info");
  if (input.scan && input.camera) input.scan.disabled = false;

  let countdownId = 0;
  const every = (globalThis as { setInterval?: (fn: () => void, ms: number) => number }).setInterval;
  const clear = (globalThis as { clearInterval?: (id: number) => void }).clearInterval;
  const wipeSecrets = (): void => {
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

  const updateSubmitEnabled = (): void => {
    if (finished || !params) {
      input.submit.disabled = true;
      if (input.clear) input.clear.hidden = true;
      return;
    }
    const hasText = input.payload.value.trim().length > 0;
    input.submit.disabled = !hasText;
    if (input.clear) input.clear.hidden = input.payload.value.length === 0;
  };

  const settle = (done: Promise<void>): void => {
    input.onSettle?.(done);
  };

  const runSubmit = async (): Promise<void> => {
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

function asAttrSink(node: unknown): AttrSink | null {
  if (!node || typeof node !== "object") return null;
  const sink = node as { setAttribute?: unknown };
  if (typeof sink.setAttribute !== "function") return null;
  return sink as AttrSink;
}

function asHiddenBox(node: unknown): HiddenBox | null {
  if (!node || typeof node !== "object" || !("hidden" in node)) return null;
  const box = node as { hidden?: unknown };
  if (typeof box.hidden !== "boolean") return null;
  return box as HiddenBox;
}

function asText(node: unknown): TextSink | null {
  if (!node || typeof node !== "object" || !("textContent" in node)) return null;
  return node as TextSink;
}

function asField(node: unknown): PayloadField | null {
  if (!node || typeof node !== "object") return null;
  const field = node as { value?: unknown; addEventListener?: unknown };
  if (typeof field.value !== "string" || typeof field.addEventListener !== "function") return null;
  return field as PayloadField;
}

function asButton(node: unknown): ActionButton | null {
  if (!node || typeof node !== "object") return null;
  const button = node as { disabled?: unknown; addEventListener?: unknown };
  if (typeof button.disabled !== "boolean" || typeof button.addEventListener !== "function") return null;
  return button as ActionButton;
}

function asVideo(node: unknown): VideoBox | null {
  if (!node || typeof node !== "object") return null;
  const video = node as {
    play?: unknown;
    readyState?: unknown;
    videoWidth?: unknown;
    videoHeight?: unknown;
  };
  if (typeof video.play !== "function") return null;
  if (typeof video.readyState !== "number") return null;
  if (typeof video.videoWidth !== "number" || typeof video.videoHeight !== "number") return null;
  return video as VideoBox;
}

async function postJson(path: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
  const fetchFn = (globalThis as {
    fetch?: (
      input: string,
      init: { method: "POST"; headers: { "content-type": string }; body: string },
    ) => Promise<{ json(): Promise<unknown> }>;
  }).fetch;
  if (!fetchFn) return {};
  try {
    const response = await fetchFn(path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    const parsed = await response.json();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    return parsed as Record<string, unknown>;
  } catch {
    return {};
  }
}

function boot(): void {
  const host = globalThis as {
    document?: { getElementById?: (id: string) => unknown };
    location?: { hash?: string; pathname?: string };
    history?: { replaceState?: (data: unknown, unused: string, url?: string) => void };
  };
  const doc = host.document;
  if (!doc || typeof doc.getElementById !== "function") return;
  const fingerprint = asText(doc.getElementById("fingerprint"));
  const countdown = asText(doc.getElementById("countdown"));
  const status = asText(doc.getElementById("status"));
  const payload = asField(doc.getElementById("payload"));
  const submit = asButton(doc.getElementById("submit"));
  if (!fingerprint || !countdown || !status || !payload || !submit) return;
  void mount({
    hash: host.location?.hash ?? "",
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
      host.history?.replaceState?.(null, "", host.location?.pathname ?? "/p");
    },
  });
}

boot();
