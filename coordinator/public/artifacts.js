const app = document.getElementById("app");
const SAFE_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SAFE_DOWNLOAD_RE =
  /^\/artifacts\/[A-Za-z0-9][A-Za-z0-9._-]{0,63}\/[A-Za-z0-9][A-Za-z0-9._-]{0,63}\/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SHA256_RE = /^[0-9a-f]{64}$/i;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function link(href, className, text) {
  const node = el("a", className, text);
  node.setAttribute("href", href);
  return node;
}

function isSafeHttpsUrl(value) {
  if (typeof value !== "string" || value.length === 0 || value.length > 2048) return false;
  if (!/^https:\/\//i.test(value) || /[\s\x00-\x1f\x7f]/.test(value)) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" && parsed.hostname.length > 0 && !parsed.username && !parsed.password;
  } catch {
    return false;
  }
}

function isSafeDownloadPath(value) {
  return typeof value === "string" && SAFE_DOWNLOAD_RE.test(value) && !value.includes("..");
}

function formatPlatform(file) {
  const os = typeof file?.os === "string" && file.os.length > 0 ? file.os : "";
  const arch = typeof file?.arch === "string" && file.arch.length > 0 ? file.arch : "";
  if (os && arch) return `${os}/${arch}`;
  return os || arch;
}

function newestDateFromFiles(files) {
  let newestMs = -1;
  for (const file of files) {
    if (typeof file?.uploaded !== "string") continue;
    const parsed = Date.parse(file.uploaded);
    if (!Number.isNaN(parsed) && parsed > newestMs) {
      newestMs = parsed;
    }
  }
  return newestMs >= 0 ? new Date(newestMs).toISOString().slice(0, 10) : "—";
}

function formatBytes(bytes) {
  if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  const precision = value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(precision)} ${units[idx]}`;
}

function formatDate(iso) {
  if (typeof iso !== "string") return "—";
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) return "—";
  return new Date(parsed).toISOString().slice(0, 10);
}

function copyWithFeedback(button, value, idleLabel) {
  const clipboard = navigator.clipboard;
  if (!clipboard || typeof clipboard.writeText !== "function") return;
  void clipboard.writeText(value).then(
    () => {
      button.textContent = "Copied";
      window.setTimeout(() => {
        button.textContent = idleLabel;
      }, 1500);
    },
    () => {},
  );
}

function routeFromLocation() {
  const pathname = window.location.pathname;
  if (pathname === "/artifacts" || pathname === "/artifacts/") {
    return { kind: "root" };
  }
  if (pathname.startsWith("/artifacts/")) {
    const rest = pathname.slice("/artifacts/".length);
    const parts = rest.split("/").filter((part) => part.length > 0);
    if (parts.length === 1) {
      return { kind: "artifact", name: parts[0] };
    }
  }
  return { kind: "not_found" };
}

function navigate(path) {
  if (window.location.pathname === path) return;
  window.history.pushState(null, "", path);
  void render();
}

function wireSpaLink(anchor, path) {
  anchor.addEventListener("click", (event) => {
    if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
      return;
    }
    event.preventDefault();
    navigate(path);
  });
  return anchor;
}

async function fetchJson(path) {
  const separator = path.includes("?") ? "&" : "?";
  const response = await fetch(`${path}${separator}format=json`, {
    headers: { accept: "application/json" },
  });
  let body = null;
  try {
    body = await response.json();
  } catch {
    body = null;
  }
  return { status: response.status, ok: response.ok, body };
}

function renderMessageState(title, message, backHref) {
  const box = el("section", "empty-state");
  box.appendChild(el("h2", "", title));
  box.appendChild(el("p", "", message));
  const actions = el("div", "actions");
  if (backHref) {
    const back = wireSpaLink(link(backHref, "btn", "Back to Artifacts"), backHref);
    actions.appendChild(back);
  }
  const retry = el("button", "btn", "Retry");
  retry.setAttribute("type", "button");
  retry.addEventListener("click", () => {
    void render();
  });
  actions.appendChild(retry);
  box.appendChild(actions);
  app.replaceChildren(box);
}

function renderIndex(data) {
  const items = Array.isArray(data?.items) ? data.items : [];
  const head = el("div", "page-head");
  const titleWrap = el("div");
  titleWrap.appendChild(el("h1", "", "Artifacts"));
  titleWrap.appendChild(
    el("p", "page-sub", "Published tool binaries hosted in R2. Read-only distribution."),
  );
  head.appendChild(titleWrap);

  const jsonLink = link("/artifacts?format=json", "btn btn-sm mono", "JSON");
  head.appendChild(jsonLink);

  if (items.length === 0) {
    const empty = el("section", "empty-state");
    empty.appendChild(el("h2", "", "No artifacts published yet"));
    empty.appendChild(
      el(
        "p",
        "",
        "Upload binaries directly to the R2 bucket using the <name>/<version>/<filename> key structure:",
      ),
    );
    empty.appendChild(
      el(
        "pre",
        "mono",
        "npx wrangler r2 object put devctl-artifacts/mihomo/v1.19.0/mihomo-darwin-arm64-v1.19.0.gz \\\n  --file ./mihomo-darwin-arm64-v1.19.0.gz --remote",
      ),
    );
    app.replaceChildren(head, empty);
    return;
  }

  const toolbar = el("div", "toolbar");
  const search = el("input", "search-input");
  search.setAttribute("type", "search");
  search.setAttribute("placeholder", "Filter artifacts…");
  search.setAttribute("aria-label", "Filter artifacts");

  const count = el("span", "card-meta num", `${items.length} ${items.length === 1 ? "artifact" : "artifacts"}`);
  toolbar.appendChild(search);
  toolbar.appendChild(count);

  const hasLatest = items.some((item) => typeof item?.latest === "string" && item.latest.length > 0);
  const colCount = hasLatest ? 4 : 3;

  const panel = el("div", "panel");
  const table = el("table", "table table-row-hover");
  const thead = el("thead");
  const headRow = el("tr");
  headRow.appendChild(el("th", "", "Artifact"));
  if (hasLatest) {
    headRow.appendChild(el("th", "", "Latest"));
  }
  headRow.appendChild(el("th", "hide-sm", "Endpoint"));
  const rightTh = el("th", "cell-right", "");
  headRow.appendChild(rightTh);
  thead.appendChild(headRow);

  const tbody = el("tbody");
  table.appendChild(thead);
  table.appendChild(tbody);
  panel.appendChild(table);

  function updateRows() {
    const query = search.value.trim().toLowerCase();
    const filtered = query
      ? items.filter((item) => typeof item.name === "string" && item.name.toLowerCase().includes(query))
      : items;
    count.textContent = `${filtered.length} of ${items.length} ${items.length === 1 ? "artifact" : "artifacts"}`;
    if (query === "") {
      count.textContent = `${items.length} ${items.length === 1 ? "artifact" : "artifacts"}`;
    }

    const rows = [];
    for (const item of filtered) {
      if (typeof item?.name !== "string" || !SAFE_SEGMENT_RE.test(item.name) || item.name.includes("..")) {
        continue;
      }
      const href = `/artifacts/${encodeURIComponent(item.name)}`;
      const tr = el("tr");

      const nameTd = el("td");
      const nameLink = wireSpaLink(link(href, "mono file-name", item.name), href);
      nameTd.appendChild(nameLink);
      if (item.type === "app" || item.type === "data") {
        nameTd.appendChild(document.createTextNode(" "));
        nameTd.appendChild(el("span", "badge mono", item.type));
      }
      tr.appendChild(nameTd);

      if (hasLatest) {
        const latestTd = el("td");
        if (typeof item.latest === "string" && item.latest.length > 0) {
          latestTd.appendChild(el("span", "badge mono", item.latest));
        } else {
          latestTd.appendChild(el("span", "card-meta", "—"));
        }
        tr.appendChild(latestTd);
      }

      const pathTd = el("td", "hide-sm mono card-meta", href);

      const actionTd = el("td", "cell-right");
      const viewLink = wireSpaLink(link(href, "btn btn-sm", "Versions →"), href);
      actionTd.appendChild(viewLink);

      tr.appendChild(pathTd);
      tr.appendChild(actionTd);
      rows.push(tr);
    }
    if (rows.length === 0) {
      const tr = el("tr");
      const td = el("td", "card-meta", "No matching artifacts.");
      td.setAttribute("colspan", String(colCount));
      tr.appendChild(td);
      rows.push(tr);
    }
    tbody.replaceChildren(...rows);
  }

  search.addEventListener("input", updateRows);
  updateRows();

  app.replaceChildren(head, toolbar, panel);
}

function renderDetail(name, data) {
  const versions = Array.isArray(data?.versions) ? data.versions : [];
  const totalFiles = versions.reduce(
    (sum, ver) => sum + (Array.isArray(ver.files) ? ver.files.length : 0),
    0,
  );

  const breadcrumb = el("nav", "breadcrumb");
  breadcrumb.setAttribute("aria-label", "Breadcrumb");
  breadcrumb.appendChild(wireSpaLink(link("/artifacts", "", "Artifacts"), "/artifacts"));
  breadcrumb.appendChild(el("span", "", "/"));
  breadcrumb.appendChild(el("span", "mono", name));

  const head = el("div", "page-head");
  const titleWrap = el("div");
  titleWrap.appendChild(el("h1", "mono", name));
  const summaryBase = `${versions.length} ${versions.length === 1 ? "version" : "versions"} · ${totalFiles} ${totalFiles === 1 ? "file" : "files"}`;
  const summaryText =
    typeof data?.latest === "string" && data.latest.length > 0
      ? `${summaryBase} · Latest ${data.latest}`
      : summaryBase;
  titleWrap.appendChild(el("p", "page-sub num", summaryText));
  head.appendChild(titleWrap);

  const detailActions = el("div", "actions");
  detailActions.appendChild(
    link(`/artifacts/${encodeURIComponent(name)}?format=json`, "btn btn-sm mono", "JSON"),
  );
  detailActions.appendChild(wireSpaLink(link("/artifacts", "btn btn-sm", "All Artifacts"), "/artifacts"));
  head.appendChild(detailActions);

  let activeVersion = "all";
  const pillsWrap = el("div", "filter-pills");
  const releasesWrap = el("div");

  function renderVersionBlocks() {
    const visible =
      activeVersion === "all"
        ? versions
        : versions.filter((ver) => ver.version === activeVersion);

    const blocks = [];
    for (const ver of visible) {
      if (typeof ver?.version !== "string") continue;
      const files = Array.isArray(ver.files) ? ver.files : [];
      const block = el("section", "release");

      const rHead = el("div", "release-head");
      const tagWrap = el("div", "release-tag");
      tagWrap.appendChild(el("span", "mono", ver.version));
      if (data?.latest && data.latest === ver.version) {
        tagWrap.appendChild(el("span", "badge badge-accent", "Latest"));
      }
      rHead.appendChild(tagWrap);

      const sideWrap = el("div", "release-side");
      const newestDate = newestDateFromFiles(files);
      const countText = `${files.length} ${files.length === 1 ? "file" : "files"}`;
      const metaText = newestDate === "—" ? countText : `${countText} · ${newestDate}`;
      sideWrap.appendChild(el("div", "release-meta num", metaText));

      if (isSafeHttpsUrl(ver.upstream_url)) {
        const verifyLink = link(ver.upstream_url, "btn btn-sm", "Verify on GitHub");
        verifyLink.setAttribute("target", "_blank");
        verifyLink.setAttribute("rel", "noopener noreferrer");
        sideWrap.appendChild(verifyLink);
      }

      rHead.appendChild(sideWrap);
      block.appendChild(rHead);

      const table = el("table", "table table-row-hover");
      const thead = el("thead");
      const hRow = el("tr");
      hRow.appendChild(el("th", "", "File"));
      hRow.appendChild(el("th", "cell-right", "Size"));
      hRow.appendChild(el("th", "cell-right hide-sm", "Uploaded"));
      hRow.appendChild(el("th", "cell-right", ""));
      thead.appendChild(hRow);

      const tbody = el("tbody");
      for (const file of files) {
        if (typeof file?.name !== "string" || !isSafeDownloadPath(file?.download_url)) continue;
        const tr = el("tr");

        const fileTd = el("td");
        const dlAnchor = link(file.download_url, "mono file-name", file.name);
        dlAnchor.setAttribute("download", file.name);
        fileTd.appendChild(dlAnchor);

        const platform = formatPlatform(file);
        const hasSha = typeof file.sha256 === "string" && SHA256_RE.test(file.sha256);
        if (platform || hasSha) {
          const metaRow = el("div", "file-meta");
          if (platform) {
            metaRow.appendChild(el("span", "badge mono", platform));
          }
          if (hasSha) {
            const digest = file.sha256.toLowerCase();
            const shaLabel = `sha256:${digest.slice(0, 12)}…`;
            const shaBtn = el("button", "sha-btn mono", shaLabel);
            shaBtn.setAttribute("type", "button");
            shaBtn.setAttribute("title", `Copy SHA-256: ${digest}`);
            shaBtn.setAttribute("aria-label", `Copy SHA-256 for ${file.name}`);
            shaBtn.addEventListener("click", () => {
              copyWithFeedback(shaBtn, digest, shaLabel);
            });
            metaRow.appendChild(shaBtn);
          }
          fileTd.appendChild(metaRow);
        }

        const sizeTd = el("td", "cell-right num card-meta", formatBytes(file.size));
        const dateTd = el("td", "cell-right num card-meta hide-sm", formatDate(file.uploaded));

        const actTd = el("td", "cell-right");
        const wrap = el("div", "row-actions");
        const curlBtn = el("button", "btn btn-sm", "Copy curl");
        curlBtn.setAttribute("type", "button");
        const curlCmd = `curl -fLO ${window.location.origin}${file.download_url}`;
        curlBtn.addEventListener("click", () => {
          copyWithFeedback(curlBtn, curlCmd, "Copy curl");
        });

        const dlBtn = link(file.download_url, "btn btn-sm", "Download");
        dlBtn.setAttribute("download", file.name);

        wrap.appendChild(curlBtn);
        wrap.appendChild(dlBtn);
        actTd.appendChild(wrap);

        tr.appendChild(fileTd);
        tr.appendChild(sizeTd);
        tr.appendChild(dateTd);
        tr.appendChild(actTd);
        tbody.appendChild(tr);
      }

      table.appendChild(thead);
      table.appendChild(tbody);
      block.appendChild(table);
      blocks.push(block);
    }

    releasesWrap.replaceChildren(...blocks);
  }

  function renderPills() {
    if (versions.length <= 1) {
      pillsWrap.replaceChildren();
      return;
    }
    const buttons = [];
    const allBtn = el("button", activeVersion === "all" ? "pill is-active" : "pill", "All");
    allBtn.setAttribute("type", "button");
    allBtn.addEventListener("click", () => {
      activeVersion = "all";
      renderPills();
      renderVersionBlocks();
    });
    buttons.push(allBtn);

    for (const ver of versions) {
      if (typeof ver?.version !== "string") continue;
      const pill = el(
        "button",
        activeVersion === ver.version ? "pill is-active" : "pill",
        ver.version,
      );
      pill.setAttribute("type", "button");
      pill.addEventListener("click", () => {
        activeVersion = ver.version;
        renderPills();
        renderVersionBlocks();
      });
      buttons.push(pill);
    }
    pillsWrap.replaceChildren(...buttons);
  }

  renderPills();
  renderVersionBlocks();

  const nodes = [breadcrumb, head];
  if (versions.length > 1) nodes.push(pillsWrap);
  nodes.push(releasesWrap);
  app.replaceChildren(...nodes);
}

async function render() {
  if (!app) return;
  const route = routeFromLocation();
  if (route.kind === "not_found") {
    document.title = "Not Found — DevCTL Coordinator";
    renderMessageState("Page not found", "The requested artifact path is not valid.", "/artifacts");
    return;
  }

  app.replaceChildren(el("p", "status-line", "Loading artifacts…"));

  try {
    if (route.kind === "root") {
      document.title = "Artifacts — DevCTL Coordinator";
      const res = await fetchJson("/artifacts");
      if (!res.ok || !res.body) {
        renderMessageState("Unable to load artifacts", "The artifact gateway returned an error.", null);
        return;
      }
      renderIndex(res.body);
      return;
    }

    document.title = `${route.name} — Artifacts — DevCTL Coordinator`;
    const res = await fetchJson(`/artifacts/${encodeURIComponent(route.name)}`);
    if (res.status === 404) {
      renderMessageState(
        "Artifact not found",
        `No published files were found for "${route.name}".`,
        "/artifacts",
      );
      return;
    }
    if (!res.ok || !res.body) {
      renderMessageState("Unable to load artifact", "The artifact gateway returned an error.", "/artifacts");
      return;
    }
    renderDetail(route.name, res.body);
  } catch {
    renderMessageState("Network error", "Could not reach the artifact gateway.", "/artifacts");
  }
}

window.addEventListener("popstate", () => {
  void render();
});

void render();
