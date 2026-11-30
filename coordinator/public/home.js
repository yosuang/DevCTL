const sample = document.getElementById("curl-sample");
const copyBtn = document.getElementById("copy-curl");

const command = `curl -s ${window.location.origin}/artifacts`;
if (sample) {
  sample.textContent = command;
}

if (copyBtn) {
  copyBtn.addEventListener("click", () => {
    const clipboard = navigator.clipboard;
    if (!clipboard || typeof clipboard.writeText !== "function") {
      return;
    }
    void clipboard.writeText(command).then(
      () => {
        copyBtn.textContent = "Copied";
        window.setTimeout(() => {
          copyBtn.textContent = "Copy";
        }, 1500);
      },
      () => {},
    );
  });
}
