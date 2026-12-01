import { SELF } from "cloudflare:test";
import { expect, it, vi } from "vitest";
import { decodeB64Url, encodeB64Url, encodeHex, sha256, utf8 } from "../src/bytes";
import {
  mount,
  sealPayload,
  sessionParamsFromHash,
  type ActionButton,
  type AttrSink,
  type HiddenBox,
  type PagePost,
  type PayloadField,
  type TextSink,
  type VideoBox,
} from "../src/page";
import pageSource from "../src/page.ts?raw";
import servedSource from "../public/page.js?raw";
import qrSource from "../public/jsQR.js?raw";
import { protocol } from "../src/protocol";
import { ORIGIN, SHARE_URI, dumpSession, openSession, post, receiver } from "./support";

function textSink(): TextSink & { attrs: Record<string, string> } {
  const attrs: Record<string, string> = {};
  return {
    textContent: "",
    attrs,
    setAttribute(name: string, value: string) {
      attrs[name] = value;
    },
  };
}

function attrSink(): AttrSink & { attrs: Record<string, string> } {
  const attrs: Record<string, string> = {};
  return {
    attrs,
    setAttribute(name: string, value: string) {
      attrs[name] = value;
    },
  };
}

function field(): PayloadField & { emit(): void } {
  let listener: (() => void) | null = null;
  return {
    value: "",
    disabled: false,
    addEventListener(_type: string, fn: () => void) {
      listener = fn;
    },
    emit() {
      listener?.();
    },
  };
}

function button(): ActionButton & { attrs: Record<string, string>; emit(): void } {
  let listener: (() => void) | null = null;
  const attrs: Record<string, string> = {};
  return {
    disabled: true,
    hidden: false,
    attrs,
    setAttribute(name: string, value: string) {
      attrs[name] = value;
    },
    addEventListener(_type: string, fn: () => void) {
      listener = fn;
    },
    emit() {
      listener?.();
    },
  };
}

it("page script has no forbidden identifiers and keeps jsQR", () => {
  for (const word of protocol.browser_forbidden_identifiers) {
    expect(pageSource.includes(word), word).toBe(false);
    expect(servedSource.includes(word), `served ${word}`).toBe(false);
    expect(qrSource.includes(word), `qr ${word}`).toBe(false);
  }
  for (const source of [pageSource, servedSource]) {
    expect(source).toContain(protocol.routes.session_preview);
    expect(source).toContain(protocol.routes.session_submit);
    expect(source).toContain(protocol.envelope.name);
    expect(source).toContain(protocol.envelope.aead);
    expect(source).toContain("jsQR");
    expect(source).not.toContain('method: "GET"');
    expect(source).not.toContain("<input");
  }
});

it("parses #sc and #k fragment and encrypts locally for submit", async () => {
  const who = await receiver();
  const session = await openSession("pagereal", who);
  const keyB64 = encodeB64Url(session.key);
  const hash = `#${protocol.qr.session_fragment_parameter}=${session.capability}&${protocol.qr.key_fragment_parameter}=${keyB64}`;

  const parsed = sessionParamsFromHash(hash);
  expect(parsed).not.toBeNull();
  expect(sessionParamsFromHash(`#sc=${session.capability}`)).toBeNull();

  const fingerprintSink = textSink();
  const countdownSink = textSink();
  const statusSink = textSink();
  const payloadField = field();
  const scanBtn = button();
  const submitBtn = button();
  let settled = Promise.resolve();
  let hashCleared = false;

  const calls: string[] = [];
  const transport: PagePost = async (path, body) => {
    calls.push(path);
    const res = await post(path, body);
    expect(res.text).not.toContain(SHARE_URI);
    return res.json;
  };

  await mount({
    hash,
    fingerprint: fingerprintSink,
    countdown: countdownSink,
    status: statusSink,
    payload: payloadField,
    scan: scanBtn,
    submit: submitBtn,
    camera: null,
    post: transport,
    clearHash: () => {
      hashCleared = true;
    },
    onSettle: (done) => {
      settled = done;
    },
  });

  expect(fingerprintSink.textContent).toMatch(/^[0-9a-f]{4}(-[0-9a-f]{4}){3}$/);
  expect(countdownSink.textContent).toMatch(/^\d\d:\d\d$/);
  expect(submitBtn.disabled).toBe(true);

  payloadField.value = SHARE_URI;
  payloadField.emit();
  expect(submitBtn.disabled).toBe(false);

  submitBtn.emit();
  await settled;
  expect(calls).toEqual([protocol.routes.session_preview, protocol.routes.session_submit]);
  expect(payloadField.value).toBe("");
  expect(hashCleared).toBe(true);
  expect(submitBtn.disabled).toBe(true);
  expect(statusSink.textContent).toContain("Sent securely");

  // Verify the stored ciphertext decrypts cleanly with key and AAD.
  const dumped = await dumpSession(session.name);
  expect(dumped.state).toBe("submitted");
  expect(dumped.envelope).toBeTypeOf("string");
  const envObj = JSON.parse(dumped.envelope!) as { v: number; aead: string; nonce: string; ct: string };
  expect(envObj.v).toBe(1);
  expect(envObj.aead).toBe("aes-256-gcm");

  const sessionHash = await sha256(decodeB64Url(session.capability)!);
  const aadPrefix = utf8(protocol.envelope.name);
  const aad = new Uint8Array(aadPrefix.length + 1 + 32);
  aad.set(aadPrefix, 0);
  aad[aadPrefix.length] = 0;
  aad.set(sessionHash, aadPrefix.length + 1);
  const aesKey = await crypto.subtle.importKey("raw", new Uint8Array(session.key), { name: "AES-GCM" }, false, [
    "decrypt",
  ]);
  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: new Uint8Array(decodeB64Url(envObj.nonce)!), additionalData: aad, tagLength: 128 },
    aesKey,
    new Uint8Array(decodeB64Url(envObj.ct)!),
  );
  expect(new TextDecoder().decode(plainBuf)).toBe(SHARE_URI);
  expect(encodeHex(sessionHash)).toBe(session.name);

  // Confirm sealPayload helper also produces valid envelope.
  const sealed = await sealPayload(parsed!, "vless://test");
  expect(JSON.parse(sealed).aead).toBe("aes-256-gcm");

  // Served assets check.
  const script = await SELF.fetch(`${ORIGIN}/page.js`);
  expect(script.status).toBe(200);
  expect(await script.text()).not.toContain("decrypt");
  const css = await SELF.fetch(`${ORIGIN}/p.css`);
  expect(css.status).toBe(200);
  const decoder = await SELF.fetch(`${ORIGIN}/jsQR.js`);
  expect(decoder.status).toBe(200);
});

it("keeps camera hidden on permission denial, toggles scanner UI, and supports clear button", async () => {
  const cssRes = await SELF.fetch(`${ORIGIN}/p.css`);
  expect(cssRes.status).toBe(200);
  const servedCss = await cssRes.text();
  expect(servedCss).toMatch(/\[hidden\]\s*\{[^}]*display:\s*none/s);

  const who = await receiver();
  const session = await openSession("pagecam", who);
  const keyB64 = encodeB64Url(session.key);
  const hash = `#${protocol.qr.session_fragment_parameter}=${session.capability}&${protocol.qr.key_fragment_parameter}=${keyB64}`;

  const fingerprintSink = textSink();
  const countdownSink = textSink();
  const statusSink = textSink();
  const scanLabelSink = textSink();
  const payloadField = field();
  const scanBtn = button();
  const clearBtn = button();
  const submitBtn = button();
  const scannerBox: HiddenBox = { hidden: false };
  const sessionBar: HiddenBox = { hidden: true };
  const countdownPill = attrSink();
  const card = attrSink();
  const video: VideoBox = {
    srcObject: null,
    hidden: false,
    readyState: 0,
    videoWidth: 0,
    videoHeight: 0,
    async play() {},
  };

  let settled = Promise.resolve();
  const transport: PagePost = async (path, body) => {
    const res = await post(path, body);
    return res.json;
  };

  let allowCamera = false;
  let stoppedTracks = 0;
  const fakeStream = {
    getTracks() {
      return [
        {
          stop() {
            stoppedTracks += 1;
          },
        },
      ];
    },
  };

  vi.stubGlobal("jsQR", () => null);
  vi.stubGlobal("navigator", {
    mediaDevices: {
      async getUserMedia() {
        if (!allowCamera) throw new Error("NotAllowedError");
        return fakeStream;
      },
    },
  });

  try {
    await mount({
      hash,
      fingerprint: fingerprintSink,
      countdown: countdownSink,
      status: statusSink,
      payload: payloadField,
      scan: scanBtn,
      scanLabel: scanLabelSink,
      clear: clearBtn,
      submit: submitBtn,
      camera: video,
      scannerBox,
      sessionBar,
      countdownPill,
      card,
      post: transport,
      onSettle: (done) => {
        settled = done;
      },
    });

    expect(card.attrs["data-state"]).toBe("active");
    expect(sessionBar.hidden).toBe(false);
    expect(scannerBox.hidden).toBe(true);
    expect(video.hidden).toBe(true);
    expect(clearBtn.hidden).toBe(true);
    expect(scanBtn.disabled).toBe(false);
    expect(scanBtn.attrs["aria-pressed"]).toBe("false");

    // 1. Permission denied keeps camera and scannerBox hidden.
    scanBtn.emit();
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(video.hidden).toBe(true);
    expect(scannerBox.hidden).toBe(true);
    expect(scanBtn.attrs["aria-pressed"]).toBe("false");
    expect(scanLabelSink.textContent).toBe("Scan QR");
    expect(statusSink.textContent).toContain("Camera permission was denied");
    expect(statusSink.attrs["data-tone"]).toBe("warning");

    // 2. Permission granted reveals scannerBox and toggles cleanly to stop.
    allowCamera = true;
    scanBtn.emit();
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(video.hidden).toBe(false);
    expect(scannerBox.hidden).toBe(false);
    expect(scanBtn.attrs["aria-pressed"]).toBe("true");
    expect(scanLabelSink.textContent).toBe("Stop scan");

    scanBtn.emit();
    expect(stoppedTracks).toBe(1);
    expect(video.hidden).toBe(true);
    expect(scannerBox.hidden).toBe(true);
    expect(scanBtn.attrs["aria-pressed"]).toBe("false");
    expect(scanLabelSink.textContent).toBe("Scan QR");

    // 3. Typing enables clear & submit; clicking clear resets both.
    payloadField.value = SHARE_URI;
    payloadField.emit();
    expect(clearBtn.hidden).toBe(false);
    expect(submitBtn.disabled).toBe(false);

    clearBtn.emit();
    expect(payloadField.value).toBe("");
    expect(clearBtn.hidden).toBe(true);
    expect(submitBtn.disabled).toBe(true);

    // 4. Submit cleanly so intervals and secrets are cleared.
    payloadField.value = SHARE_URI;
    payloadField.emit();
    submitBtn.emit();
    await settled;
    expect(card.attrs["data-state"]).toBe("sent");
    expect(statusSink.attrs["data-tone"]).toBe("success");
    expect(countdownPill.attrs["data-urgency"]).toBe("done");
  } finally {
    vi.unstubAllGlobals();
  }
});
