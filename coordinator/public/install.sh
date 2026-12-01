#!/bin/sh
set -eu

DEFAULT_COORDINATOR="https://devctl.yosuang.dev"
COORDINATOR="${DEVCTL_COORDINATOR:-$DEFAULT_COORDINATOR}"
INSTALL_DIR="${DEVCTL_INSTALL_DIR:-}"

usage() {
  cat <<'EOF'
Usage: install.sh [--install-dir <dir>] [--coordinator <url>]

Installs the latest devctl release from the DevCTL Artifact Gateway into ~/.devctl/bin.
EOF
}

fail() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --install-dir)
      [ "$#" -ge 2 ] || fail "missing value for --install-dir"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --coordinator)
      [ "$#" -ge 2 ] || fail "missing value for --coordinator"
      COORDINATOR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      fail "unknown option: $1"
      ;;
  esac
done

if [ -z "$INSTALL_DIR" ]; then
  if [ -z "${HOME:-}" ]; then
    fail "HOME is not set; pass --install-dir <dir>"
  fi
  CONFIG_DIR="${DEVCTL_CONFIG_DIR:-${HOME}/.devctl}"
  INSTALL_DIR="${CONFIG_DIR}/bin"
fi

# Check whether devctl is already installed before touching the network.
existing_bin=""
if [ -e "${INSTALL_DIR}/devctl" ]; then
  existing_bin="${INSTALL_DIR}/devctl"
elif existing_in_path="$(command -v devctl 2>/dev/null || true)" && [ -n "$existing_in_path" ]; then
  existing_bin="$existing_in_path"
fi

if [ -n "$existing_bin" ]; then
  printf 'devctl is already installed at %s.\n' "$existing_bin"
  printf 'To update to the latest version, run:\n  devctl update\n'
  exit 0
fi

# Strip trailing slash and validate coordinator origin.
COORDINATOR="${COORDINATOR%/}"
case "$COORDINATOR" in
  https://*)
    ;;
  http://localhost|http://localhost:*|http://127.0.0.1|http://127.0.0.1:*|http://\[::1\]|http://\[::1\]:*)
    ;;
  *)
    fail "coordinator URL must use https (or loopback http): $COORDINATOR"
    ;;
esac

case "$COORDINATOR" in
  *" "*|*"	"*|*"?"*|*"#"*)
    fail "invalid coordinator origin: $COORDINATOR"
    ;;
esac

# Detect OS and architecture.
uname_s="$(uname -s)"
case "$uname_s" in
  Darwin)
    TARGET_OS="darwin"
    ;;
  Linux)
    TARGET_OS="linux"
    ;;
  MINGW*|MSYS*|CYGWIN*)
    fail "Windows detected; use PowerShell: irm ${DEFAULT_COORDINATOR}/install.ps1 | iex"
    ;;
  *)
    fail "unsupported operating system: $uname_s"
    ;;
esac

uname_m="$(uname -m)"
case "$uname_m" in
  x86_64|amd64)
    TARGET_ARCH="amd64"
    if [ "$TARGET_OS" = "darwin" ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = "1" ]; then
      TARGET_ARCH="arm64"
    fi
    ;;
  arm64|aarch64)
    TARGET_ARCH="arm64"
    ;;
  armv7l|armv6l|arm)
    TARGET_ARCH="arm"
    ;;
  *)
    fail "unsupported architecture: $uname_m"
    ;;
esac

fetch_text() {
  url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 15 --max-time 60 -H "Accept: application/json" -A "devctl-installer" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- --header="Accept: application/json" --user-agent="devctl-installer" "$url"
  else
    fail "curl or wget is required"
  fi
}

compute_sha256() {
  file_path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file_path" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file_path" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file_path" | awk '{print tolower($NF)}'
  else
    fail "sha256sum, shasum, or openssl is required to verify checksum"
  fi
}

download_with_resume() {
  url="$1"
  dest="$2"
  attempt=1
  max_attempts=5
  delay=1

  while [ "$attempt" -le "$max_attempts" ]; do
    if command -v curl >/dev/null 2>&1; then
      rc=0
      if [ -s "$dest" ]; then
        curl -fsSL --connect-timeout 15 --max-time 300 -A "devctl-installer" -C - -o "$dest" "$url" || rc=$?
        if [ "$rc" -eq 33 ]; then
          # Server did not accept Range resume; restart cleanly from byte 0.
          rm -f "$dest"
          rc=0
          curl -fsSL --connect-timeout 15 --max-time 300 -A "devctl-installer" -o "$dest" "$url" || rc=$?
        fi
      else
        curl -fsSL --connect-timeout 15 --max-time 300 -A "devctl-installer" -o "$dest" "$url" || rc=$?
      fi
      [ "$rc" -eq 0 ] && return 0
    elif command -v wget >/dev/null 2>&1; then
      if wget -q -c --user-agent="devctl-installer" -O "$dest" "$url"; then
        return 0
      fi
    else
      fail "curl or wget is required"
    fi

    if [ "$attempt" -eq "$max_attempts" ]; then
      return 1
    fi
    sleep "$delay"
    if [ "$delay" -lt 8 ]; then
      delay=$((delay * 2))
    fi
    attempt=$((attempt + 1))
  done
  return 1
}

parse_manifest() {
  LC_ALL=C awk -v want_os="$1" -v want_arch="$2" '
  BEGIN {
    depth = 0
    in_str = 0
    esc = 0
    str_buf = ""
    bare_buf = ""
    in_bare = 0
    root_source = ""
    root_latest = ""
    ver_count = 0
    file_count = 0
    pending_key = ""
    expect_val = 0
  }
  function push_ctx(kind, ctx) {
    depth++
    stack_kind[depth] = kind
    stack_ctx[depth] = ctx
    key_at[depth] = ""
    expect_at[depth] = 0
  }
  function pop_ctx() {
    if (depth <= 0) return
    if (stack_ctx[depth] == "file") {
      file_count++
      f_ver[file_count] = cur_ver
      f_name[file_count] = cur_f_name
      f_size[file_count] = cur_f_size
      f_sha[file_count] = cur_f_sha
      f_url[file_count] = cur_f_url
      f_os[file_count] = cur_f_os
      f_arch[file_count] = cur_f_arch
    }
    delete stack_kind[depth]
    delete stack_ctx[depth]
    delete key_at[depth]
    delete expect_at[depth]
    depth--
  }
  function assign_scalar(val) {
    ctx = stack_ctx[depth]
    k = key_at[depth]
    if (ctx == "root") {
      if (k == "source") root_source = val
      else if (k == "latest") root_latest = val
    } else if (ctx == "version") {
      if (k == "version") cur_ver = val
    } else if (ctx == "file") {
      if (k == "name") cur_f_name = val
      else if (k == "size") cur_f_size = val
      else if (k == "sha256") cur_f_sha = val
      else if (k == "download_url") cur_f_url = val
      else if (k == "os") cur_f_os = val
      else if (k == "arch") cur_f_arch = val
    }
    key_at[depth] = ""
    expect_at[depth] = 0
  }
  function flush_bare() {
    if (!in_bare) return
    in_bare = 0
    if (expect_at[depth]) {
      assign_scalar(bare_buf)
    }
    bare_buf = ""
  }
  function handle_string(s) {
    if (stack_kind[depth] == "{") {
      if (!expect_at[depth] && key_at[depth] == "") {
        key_at[depth] = s
      } else if (expect_at[depth]) {
        assign_scalar(s)
      }
    }
  }
  {
    line = $0 "\n"
    n = length(line)
    for (i = 1; i <= n; i++) {
      ch = substr(line, i, 1)
      if (in_str) {
        if (esc) {
          if (ch == "n") str_buf = str_buf "\n"
          else if (ch == "r") str_buf = str_buf "\r"
          else if (ch == "t") str_buf = str_buf "\t"
          else str_buf = str_buf ch
          esc = 0
        } else if (ch == "\\") {
          esc = 1
        } else if (ch == "\"") {
          in_str = 0
          handle_string(str_buf)
          str_buf = ""
        } else {
          str_buf = str_buf ch
        }
        continue
      }

      if (ch == "\"") {
        flush_bare()
        in_str = 1
        str_buf = ""
        continue
      }

      if (ch == "{" || ch == "[" || ch == "}" || ch == "]" || ch == ":" || ch == "," || ch == " " || ch == "\t" || ch == "\r" || ch == "\n") {
        flush_bare()
      } else {
        in_bare = 1
        bare_buf = bare_buf ch
        continue
      }

      if (ch == "{") {
        parent_ctx = (depth > 0 ? stack_ctx[depth] : "")
        if (depth == 0) {
          push_ctx("{", "root")
        } else if (parent_ctx == "versions") {
          cur_ver = ""
          push_ctx("{", "version")
        } else if (parent_ctx == "files") {
          cur_f_name = ""; cur_f_size = ""; cur_f_sha = ""; cur_f_url = ""; cur_f_os = ""; cur_f_arch = ""
          push_ctx("{", "file")
        } else {
          push_ctx("{", "ignore")
        }
      } else if (ch == "[") {
        parent_ctx = (depth > 0 ? stack_ctx[depth] : "")
        parent_key = (depth > 0 ? key_at[depth] : "")
        if (parent_ctx == "root" && parent_key == "versions") {
          push_ctx("[", "versions")
        } else if (parent_ctx == "version" && parent_key == "files") {
          push_ctx("[", "files")
        } else {
          push_ctx("[", "ignore")
        }
      } else if (ch == "}" || ch == "]") {
        pop_ctx()
        if (depth > 0 && stack_kind[depth] == "{" && expect_at[depth]) {
          key_at[depth] = ""
          expect_at[depth] = 0
        }
      } else if (ch == ":") {
        if (depth > 0 && stack_kind[depth] == "{" && key_at[depth] != "") {
          expect_at[depth] = 1
        }
      } else if (ch == ",") {
        if (depth > 0 && stack_kind[depth] == "{") {
          key_at[depth] = ""
          expect_at[depth] = 0
        }
      }
    }
  }
  END {
    flush_bare()
    if (root_source != "manifest" || root_latest == "") exit 2
    for (j = 1; j <= file_count; j++) {
      if (f_ver[j] == root_latest && tolower(f_os[j]) == want_os && tolower(f_arch[j]) == want_arch) {
        printf "%s\t%s\t%s\t%s\t%s\n", root_latest, f_name[j], f_size[j], tolower(f_sha[j]), f_url[j]
        exit 0
      }
    }
    exit 3
  }
  '
}

MANIFEST_URL="${COORDINATOR}/artifacts/devctl?format=json"
printf 'Fetching manifest from %s...\n' "$MANIFEST_URL"
MANIFEST_JSON="$(fetch_text "$MANIFEST_URL")" || fail "failed to fetch devctl manifest from ${MANIFEST_URL}"

PARSED_LINE="$(printf '%s' "$MANIFEST_JSON" | parse_manifest "$TARGET_OS" "$TARGET_ARCH")" || rc=$?
rc="${rc:-0}"
if [ "$rc" -eq 2 ]; then
  fail "artifact gateway response is not a valid manifest (source=manifest and latest required)"
elif [ "$rc" -ne 0 ] || [ -z "$PARSED_LINE" ]; then
  fail "no published devctl artifact found for ${TARGET_OS}/${TARGET_ARCH}"
fi

OLD_IFS="$IFS"
IFS='	'
set -- $PARSED_LINE
IFS="$OLD_IFS"

VERSION="${1:-}"
FILE_NAME="${2:-}"
FILE_SIZE="${3:-}"
EXPECTED_SHA256="${4:-}"
DOWNLOAD_PATH="${5:-}"

[ -n "$VERSION" ] || fail "manifest missing latest version"
[ -n "$FILE_NAME" ] || fail "manifest missing file name"

case "$EXPECTED_SHA256" in
  *[!0-9a-f]*)
    fail "invalid sha256 in manifest"
    ;;
esac
[ "${#EXPECTED_SHA256}" -eq 64 ] || fail "invalid sha256 length in manifest"

case "$DOWNLOAD_PATH" in
  /artifacts/devctl/*)
    ;;
  *)
    fail "invalid download_url in manifest: $DOWNLOAD_PATH"
    ;;
esac
case "$DOWNLOAD_PATH" in
  *..*)
    fail "unsafe download_url in manifest: $DOWNLOAD_PATH"
    ;;
esac

if [ -n "$FILE_SIZE" ]; then
  case "$FILE_SIZE" in
    *[!0-9]*)
      fail "invalid file size in manifest: $FILE_SIZE"
      ;;
  esac
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/devctl-install.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

ARCHIVE_PATH="${TMP_DIR}/${FILE_NAME}"
DOWNLOAD_URL="${COORDINATOR}${DOWNLOAD_PATH}"

printf 'Downloading devctl %s (%s/%s)...\n' "$VERSION" "$TARGET_OS" "$TARGET_ARCH"
download_with_resume "$DOWNLOAD_URL" "$ARCHIVE_PATH" || fail "failed to download ${DOWNLOAD_URL}"

if [ -n "$FILE_SIZE" ] && [ "$FILE_SIZE" -gt 0 ]; then
  ACTUAL_SIZE="$(wc -c < "$ARCHIVE_PATH" | tr -d '[:space:]')"
  if [ "$ACTUAL_SIZE" != "$FILE_SIZE" ]; then
    fail "size mismatch: got ${ACTUAL_SIZE} bytes, want ${FILE_SIZE}"
  fi
fi

ACTUAL_SHA256="$(compute_sha256 "$ARCHIVE_PATH")"
if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
  fail "sha256 mismatch: got ${ACTUAL_SHA256}, want ${EXPECTED_SHA256}"
fi

EXTRACT_DIR="${TMP_DIR}/extracted"
mkdir -p "$EXTRACT_DIR"

case "$FILE_NAME" in
  *.tar.gz|*.tgz)
    command -v tar >/dev/null 2>&1 || fail "tar is required to extract ${FILE_NAME}"
    tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"
    ;;
  *.zip)
    if command -v unzip >/dev/null 2>&1; then
      unzip -q "$ARCHIVE_PATH" -d "$EXTRACT_DIR"
    elif command -v ditto >/dev/null 2>&1; then
      ditto -x -k "$ARCHIVE_PATH" "$EXTRACT_DIR"
    else
      fail "unzip is required to extract ${FILE_NAME}"
    fi
    ;;
  *.gz)
    command -v gzip >/dev/null 2>&1 || fail "gzip is required to extract ${FILE_NAME}"
    gzip -dc "$ARCHIVE_PATH" > "${EXTRACT_DIR}/devctl"
    ;;
  devctl)
    cp "$ARCHIVE_PATH" "${EXTRACT_DIR}/devctl"
    ;;
  *)
    fail "unsupported archive format: ${FILE_NAME}"
    ;;
esac

FOUND_BIN=""
if [ -f "${EXTRACT_DIR}/devctl" ]; then
  FOUND_BIN="${EXTRACT_DIR}/devctl"
elif [ -f "${EXTRACT_DIR}/bin/devctl" ]; then
  FOUND_BIN="${EXTRACT_DIR}/bin/devctl"
else
  FOUND_BIN="$(find "$EXTRACT_DIR" -type f -name devctl 2>/dev/null | awk '{print length($0) "\t" $0}' | sort -n | head -n 1 | cut -f2-)"
fi
[ -n "$FOUND_BIN" ] && [ -f "$FOUND_BIN" ] || fail "devctl binary not found in archive ${FILE_NAME}"

mkdir -p "$INSTALL_DIR"
DEST_BIN="${INSTALL_DIR}/devctl"
TMP_STAGE="${INSTALL_DIR}/.devctl.tmp.$$"
cp "$FOUND_BIN" "$TMP_STAGE"
chmod 0755 "$TMP_STAGE"
mv -f "$TMP_STAGE" "$DEST_BIN"

printf 'installed devctl %s -> %s\n' "$VERSION" "$DEST_BIN"
printf 'sha256: %s (verified)\n' "$ACTUAL_SHA256"

in_path=0
OLD_IFS="$IFS"
IFS=':'
for entry in ${PATH:-}; do
  entry_clean="${entry%/}"
  dir_clean="${INSTALL_DIR%/}"
  if [ "$entry_clean" = "$dir_clean" ]; then
    in_path=1
    break
  fi
done
IFS="$OLD_IFS"

if [ "$in_path" -eq 0 ]; then
  printf '\nAdd %s to your PATH to run devctl directly:\n' "$INSTALL_DIR"
  case "${SHELL:-}" in
    */zsh)
      printf '  echo '\''export PATH="%s:$PATH"'\'' >> ~/.zshrc\n' "$INSTALL_DIR"
      printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
      ;;
    */fish)
      printf '  fish_add_path %s\n' "$INSTALL_DIR"
      ;;
    *)
      printf '  echo '\''export PATH="%s:$PATH"'\'' >> ~/.bashrc\n' "$INSTALL_DIR"
      printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
      ;;
  esac
fi
