const DEFAULT_ORIGIN = "https://devctl.yosuang.dev";
const rawOrigin = window.location.origin;
const origin =
  rawOrigin.startsWith("https://") || rawOrigin.startsWith("http://")
    ? rawOrigin
    : DEFAULT_ORIGIN;

const PLATFORMS = {
  unix: {
    prompt: "$",
    command: `curl -fsSL ${origin}/install.sh | sh`,
  },
  windows: {
    prompt: "PS>",
    command: `irm ${origin}/install.ps1 | iex`,
  },
};

const tabUnix = document.getElementById("tab-unix");
const tabWindows = document.getElementById("tab-windows");
const promptEl = document.getElementById("install-prompt");
const commandEl = document.getElementById("install-command");
const copyBtn = document.getElementById("copy-install");

let activePlatform = "unix";
let copyTimer = null;

function selectPlatform(platform) {
  if (!Object.prototype.hasOwnProperty.call(PLATFORMS, platform)) {
    return;
  }
  activePlatform = platform;
  const spec = PLATFORMS[platform];

  if (promptEl) promptEl.textContent = spec.prompt;
  if (commandEl) commandEl.textContent = spec.command;

  if (tabUnix) {
    const isUnix = platform === "unix";
    tabUnix.classList.toggle("is-active", isUnix);
    tabUnix.setAttribute("aria-selected", isUnix ? "true" : "false");
  }
  if (tabWindows) {
    const isWin = platform === "windows";
    tabWindows.classList.toggle("is-active", isWin);
    tabWindows.setAttribute("aria-selected", isWin ? "true" : "false");
  }

  if (copyTimer !== null) {
    window.clearTimeout(copyTimer);
    copyTimer = null;
    if (copyBtn) copyBtn.textContent = "Copy";
  }
}

if (tabUnix) {
  tabUnix.addEventListener("click", () => selectPlatform("unix"));
}
if (tabWindows) {
  tabWindows.addEventListener("click", () => selectPlatform("windows"));
}

const initialPlatform = /windows/i.test(navigator.userAgent || "") ? "windows" : "unix";
selectPlatform(initialPlatform);

if (copyBtn) {
  copyBtn.addEventListener("click", () => {
    const clipboard = navigator.clipboard;
    if (!clipboard || typeof clipboard.writeText !== "function") {
      return;
    }
    const text = PLATFORMS[activePlatform].command;
    void clipboard.writeText(text).then(
      () => {
        if (copyTimer !== null) {
          window.clearTimeout(copyTimer);
        }
        copyBtn.textContent = "Copied";
        copyTimer = window.setTimeout(() => {
          copyBtn.textContent = "Copy";
          copyTimer = null;
        }, 1500);
      },
      () => {},
    );
  });
}
