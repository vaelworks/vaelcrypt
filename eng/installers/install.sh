#!/usr/bin/env bash
set -euo pipefail

export LC_ALL=C

RELEASE_BASE='https://github.com/vaelworks/vaelcrypt/releases/download'
RELEASE_VERSION='latest'
LATEST_FILE='latest.txt'
CHECKSUMS_FILE='SHA256SUMS.txt'
RELEASE_NAME='vcrypt'
ARCHIVE_BIN='vcrypt'
DEFAULT_LINUX_LIBC='glibc'
RELEASE_TARGETS='linux-amd64-glibc linux-arm64-glibc macos-arm64 macos-amd64 windows-amd64'

# Embedded deterministic test fixtures (generated offline; no external archive tools needed to create them).
TEST_TAR_GOOD='\0037\0213\0010\0000\0000\0000\0000\0000\0000\0377\0355\0316\0061\0016\0202\0100\0024\0004\0320\0075\0012\0107\0030\0222\0125\0317\0103\0101\0102\0261\0106\0043\0172\0177\0242\0064\0304\0316\0002\0265\0170\0257\0231\0237\0151\0376\0314\0303\0371\0332\0306\0262\0253\0044\0071\0326\0372\0312\0044\0357\0231\0344\0260\0271\0237\0375\0251\0257\0265\0164\0331\0167\0326\0352\0061\0337\0207\0133\0311\0127\0176\0375\0241\0151\0154\0355\0362\0353\0021\0000\0000\0000\0000\0000\0000\0000\0000\0000\0174\0154\0001\0207\0042\0234\0057\0000\0050\0000\0000'
TEST_TAR_TRAVERSAL='\0037\0213\0010\0000\0000\0000\0000\0000\0000\0377\0355\0324\0061\0016\0100\0100\0020\0205\0341\0075\0212\0023\0360\0304\0342\0074\0033\0331\0104\0261\0102\0054\0367\0027\0064\0242\0121\0055\0212\0377\0153\0336\0144\0232\0231\0146\0046\0272\0141\0012\0336\0044\0045\0111\0215\0265\0107\0112\0272\0247\0244\0372\0122\0357\0375\0266\0264\0326\0144\0112\0273\0326\0151\0215\0213\0233\0215\0136\0231\0365\0103\0275\0017\0141\0374\0172\0011\0174\0046\0317\0013\0037\0073\0067\0245\0174\0001\0317\0367\0177\0257\0333\0252\0052\0271\0177\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0340\0311\0006\0051\0156\0046\0323\0000\0050\0000\0000'
TEST_TAR_ABSOLUTE='\0037\0213\0010\0000\0000\0000\0000\0000\0000\0377\0355\0323\0061\0016\0100\0100\0020\0205\0341\0075\0212\0033\0170\0144\0161\0236\0225\0154\0242\0130\0041\0226\0373\0013\0032\0321\0250\0326\0052\0376\0257\0231\0227\0151\0346\0065\0023\0335\0070\0007\0157\0222\0222\0244\0326\0332\0163\0112\0172\0116\0111\0315\0055\0037\0373\0256\0262\0326\0024\0112\0133\0353\0262\0305\0325\0055\0106\0237\0334\0372\0241\0301\0207\0060\0345\0056\0201\0154\0112\0327\0307\0324\0067\0336\0377\0377\0231\0333\0106\0065\0377\0017\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0274\0331\0001\0103\0044\0240\0315\0000\0050\0000\0000'
TEST_TAR_LINK='\0037\0213\0010\0000\0000\0000\0000\0000\0000\0377\0355\0324\0061\0016\0302\0060\0014\0205\0341\0034\0045\0107\0170\0101\0241\0075\0117\0206\0110\0040\0002\0255\0232\0162\0177\0004\0135\0120\0026\0246\0044\0105\0375\0277\0345\0131\0136\0354\0305\0316\0341\0076\0247\0150\0252\0222\0244\0301\0373\0117\0112\0052\0123\0322\0371\0253\0176\0367\0107\0347\0275\0261\0252\0273\0326\0346\0231\0327\0260\0030\0065\0231\0265\0103\0227\0230\0322\0324\0173\0011\0164\0223\0256\0217\0133\0355\0031\0277\0357\0277\0250\0235\0344\0106\0143\0117\0271\0301\0163\0072\0370\0375\0003\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0340\0277\0275\0000\0376\0164\0120\0023\0000\0050\0000\0000'
TEST_TAR_HARDLINK='\0037\0213\0010\0000\0000\0000\0000\0000\0000\0377\0355\0324\0061\0012\0204\0100\0014\0205\0341\0071\0212\0107\0170\0302\0254\0071\0317\0200\0202\0305\0210\0062\0243\0367\0027\0265\0131\0154\0266\0032\0165\0361\0377\0232\0027\0322\0044\0115\0222\0303\0060\0305\0316\0025\0045\0111\0215\0367\0173\0112\0072\0247\0244\0317\0127\0275\0365\0255\0366\0336\0125\0052\0273\0326\0141\0311\0163\0110\0116\0227\0314\0172\0240\0276\0213\0161\0274\0173\0011\0334\0246\0017\0251\0055\0075\0343\0367\0375\0237\0153\0063\0063\0127\0325\0371\0202\0347\0364\0362\0373\0007\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0300\0177\0133\0001\0307\0161\0152\0230\0000\0050\0000\0000'
TEST_TAR_DASH='\0037\0213\0010\0000\0000\0000\0000\0000\0000\0377\0355\0324\0075\0012\0200\0060\0014\0206\0341\0036\0305\0013\0010\0137\0245\0352\0171\0072\0024\0034\0052\0212\0325\0373\0213\0272\0210\0243\0120\0177\0340\0175\0226\0204\0054\0311\0362\0045\0371\0176\0214\0301\0144\0045\0111\0215\0163\0173\0225\0164\0255\0222\0352\0123\0277\0315\0133\0353\0234\0051\0224\0367\0254\0303\0222\0146\0077\0031\0075\0262\0353\0203\0272\0020\0343\0360\0366\0021\0170\0115\0231\0362\0077\0200\0033\0371\0257\0052\0113\0376\0237\0100\0376\0001\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0376\0155\0005\0167\0362\0070\0074\0000\0050\0000\0000'
TEST_ZIP_GOOD='\0120\0113\0003\0004\0024\0000\0000\0000\0000\0000\0000\0000\0041\0134\0206\0246\0020\0066\0005\0000\0000\0000\0005\0000\0000\0000\0006\0000\0000\0000\0163\0141\0155\0160\0154\0145\0150\0145\0154\0154\0157\0120\0113\0001\0002\0024\0003\0024\0000\0000\0000\0000\0000\0000\0000\0041\0134\0206\0246\0020\0066\0005\0000\0000\0000\0005\0000\0000\0000\0006\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0244\0201\0000\0000\0000\0000\0163\0141\0155\0160\0154\0145\0120\0113\0005\0006\0000\0000\0000\0000\0001\0000\0001\0000\0064\0000\0000\0000\0051\0000\0000\0000\0000\0000'
TEST_ZIP_TRAVERSAL='\0120\0113\0003\0004\0024\0000\0000\0000\0000\0000\0000\0000\0041\0134\0206\0246\0020\0066\0005\0000\0000\0000\0005\0000\0000\0000\0006\0000\0000\0000\0163\0141\0155\0160\0154\0145\0150\0145\0154\0154\0157\0120\0113\0003\0004\0024\0000\0000\0000\0000\0000\0000\0000\0041\0134\0203\0026\0334\0214\0001\0000\0000\0000\0001\0000\0000\0000\0011\0000\0000\0000\0056\0056\0057\0145\0163\0143\0141\0160\0145\0170\0120\0113\0001\0002\0024\0003\0024\0000\0000\0000\0000\0000\0000\0000\0041\0134\0206\0246\0020\0066\0005\0000\0000\0000\0005\0000\0000\0000\0006\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0244\0201\0000\0000\0000\0000\0163\0141\0155\0160\0154\0145\0120\0113\0001\0002\0024\0003\0024\0000\0000\0000\0000\0000\0000\0000\0041\0134\0203\0026\0334\0214\0001\0000\0000\0000\0001\0000\0000\0000\0011\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0244\0201\0051\0000\0000\0000\0056\0056\0057\0145\0163\0143\0141\0160\0145\0120\0113\0005\0006\0000\0000\0000\0000\0002\0000\0002\0000\0153\0000\0000\0000\0121\0000\0000\0000\0000\0000'
TEST_ZIP_ABSOLUTE='\0120\0113\0003\0004\0024\0000\0000\0000\0000\0000\0000\0000\0041\0134\0206\0246\0020\0066\0005\0000\0000\0000\0005\0000\0000\0000\0006\0000\0000\0000\0163\0141\0155\0160\0154\0145\0150\0145\0154\0154\0157\0120\0113\0003\0004\0024\0000\0000\0000\0000\0000\0000\0000\0041\0134\0203\0026\0334\0214\0001\0000\0000\0000\0001\0000\0000\0000\0004\0000\0000\0000\0057\0141\0142\0163\0170\0120\0113\0001\0002\0024\0003\0024\0000\0000\0000\0000\0000\0000\0000\0041\0134\0206\0246\0020\0066\0005\0000\0000\0000\0005\0000\0000\0000\0006\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0244\0201\0000\0000\0000\0000\0163\0141\0155\0160\0154\0145\0120\0113\0001\0002\0024\0003\0024\0000\0000\0000\0000\0000\0000\0000\0041\0134\0203\0026\0334\0214\0001\0000\0000\0000\0001\0000\0000\0000\0004\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0244\0201\0051\0000\0000\0000\0057\0141\0142\0163\0120\0113\0005\0006\0000\0000\0000\0000\0002\0000\0002\0000\0146\0000\0000\0000\0114\0000\0000\0000\0000\0000'
TEST_ZIP_LINK='\0120\0113\0003\0004\0024\0000\0000\0000\0000\0000\0000\0000\0041\0134\0206\0246\0020\0066\0005\0000\0000\0000\0005\0000\0000\0000\0006\0000\0000\0000\0163\0141\0155\0160\0154\0145\0150\0145\0154\0154\0157\0120\0113\0003\0004\0024\0000\0000\0000\0000\0000\0000\0000\0041\0134\0303\0166\0013\0361\0006\0000\0000\0000\0006\0000\0000\0000\0004\0000\0000\0000\0154\0151\0156\0153\0163\0141\0155\0160\0154\0145\0120\0113\0001\0002\0024\0003\0024\0000\0000\0000\0000\0000\0000\0000\0041\0134\0206\0246\0020\0066\0005\0000\0000\0000\0005\0000\0000\0000\0006\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0244\0201\0000\0000\0000\0000\0163\0141\0155\0160\0154\0145\0120\0113\0001\0002\0024\0003\0024\0000\0000\0000\0000\0000\0000\0000\0041\0134\0303\0166\0013\0361\0006\0000\0000\0000\0006\0000\0000\0000\0004\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0377\0241\0051\0000\0000\0000\0154\0151\0156\0153\0120\0113\0005\0006\0000\0000\0000\0000\0002\0000\0002\0000\0146\0000\0000\0000\0121\0000\0000\0000\0000\0000'
TEST_ZIP_DASH='\0120\0113\0003\0004\0024\0000\0000\0000\0000\0000\0060\0200\0220\0135\0206\0246\0020\0066\0005\0000\0000\0000\0005\0000\0000\0000\0006\0000\0000\0000\0163\0141\0155\0160\0154\0145\0150\0145\0154\0154\0157\0120\0113\0003\0004\0024\0000\0000\0000\0000\0000\0060\0200\0220\0135\0206\0246\0020\0066\0005\0000\0000\0000\0005\0000\0000\0000\0007\0000\0000\0000\0055\0163\0141\0155\0160\0154\0145\0150\0145\0154\0154\0157\0120\0113\0001\0002\0024\0003\0024\0000\0000\0000\0000\0000\0060\0200\0220\0135\0206\0246\0020\0066\0005\0000\0000\0000\0005\0000\0000\0000\0006\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0200\0001\0000\0000\0000\0000\0163\0141\0155\0160\0154\0145\0120\0113\0001\0002\0024\0003\0024\0000\0000\0000\0000\0000\0060\0200\0220\0135\0206\0246\0020\0066\0005\0000\0000\0000\0005\0000\0000\0000\0007\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0000\0200\0001\0051\0000\0000\0000\0055\0163\0141\0155\0160\0154\0145\0120\0113\0005\0006\0000\0000\0000\0000\0002\0000\0002\0000\0151\0000\0000\0000\0123\0000\0000\0000\0000\0000'

die() { printf '%s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
Usage: install.sh [OPTIONS]
  [--install-dir DIR | --bin-dir DIR] [--bin-name NAME]
  [--version VERSION] [--arch ARCH] [--os OS] [--libc LIBC]
  [--base-url HTTPS_URL] [--force] [--check | --self-test] [--help]

Environment overrides (first match wins):
  Install dir : VCRYPT_INSTALL_DIR > XDG_BIN_HOME > ~/.local/bin (Unix) / %LOCALAPPDATA%\Programs\bin (Windows)
  Version     : VCRYPT_VERSION (with or without leading 'v'; default: latest via latest.txt)
  Architecture: ARCH > VCRYPT_ARCH > host detection (amd64/x64->x86_64->amd64, arm64->aarch64->arm64)
EOF
}

cleanup() {
    if [[ -n "${install_stage:-}" ]]; then rm -rf -- "$install_stage"; fi
    if [[ -n "${download_stage:-}" ]]; then rm -rf -- "$download_stage"; fi
}
install_stage=
download_stage=
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

asset_name() {
    [[ $# -eq 1 && ${#1} -le 240 && "$1" =~ ^[a-zA-Z0-9][a-zA-Z0-9._+-]*$ && "$1" != *. ]]
}

validate_base() {
    local pattern='^https://[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*(:([0-9]{1,5}))?(/[a-zA-Z0-9._~+/-]*)?$'
    [[ ${#1} -le 2048 && "$1" =~ $pattern ]] || die 'invalid HTTPS base URL'
    local port=${BASH_REMATCH[3]-}
    if [[ -n "$port" ]] && (( 10#$port < 1 || 10#$port > 65535 )); then die 'invalid HTTPS port'; fi
    case "$1/" in */./*|*/../*) die 'invalid HTTPS base path' ;; esac
}

host_platform() {
    case "$(uname -s)" in
        Linux) host_os=linux ;;
        Darwin) host_os=macos ;;
        MINGW*|MSYS*|CYGWIN*) host_os=windows ;;
        *) die 'unsupported host OS' ;;
    esac
}

safe_bin_name() {
    local stem=${1%%.*}
    [[ "$1" =~ ^[a-zA-Z0-9._-]+$ && "$1" != . && "$1" != .. ]] || return 1
    [[ "$host_os" = windows ]] || return 0
    [[ "$1" != *. ]] || return 1
    case "$stem" in
        [Cc][Oo][Nn]|[Pp][Rr][Nn]|[Aa][Uu][Xx]|[Nn][Uu][Ll]|[Cc][Oo][Mm][0-9]|[Ll][Pp][Tt][0-9]) return 1 ;;
    esac
}

resolve_destination() {
    local default_name=$1
    if [[ -z "$bin_dir" ]]; then
        bin_dir=${VCRYPT_INSTALL_DIR:-${XDG_BIN_HOME:-}}
        if [[ -z "$bin_dir" ]]; then
            if [[ "$host_os" = windows && -n "${LOCALAPPDATA:-}" ]]; then
                bin_dir="$LOCALAPPDATA/Programs/bin"
            else
                [[ -n "${HOME:-}" ]] || die 'HOME is not set'
                if [[ "$host_os" = windows ]]; then
                    bin_dir="$HOME/AppData/Local/Programs/bin"
                else
                    bin_dir="$HOME/.local/bin"
                fi
            fi
        fi
    fi
    if [[ "$host_os" = windows ]]; then
        bin_dir=$(cygpath -u -- "$bin_dir" && printf '.') || die 'invalid bin directory'
        bin_dir=${bin_dir%$'\n.'}
    fi
    while [[ "$bin_dir" = */ && "$bin_dir" != / ]]; do bin_dir=${bin_dir%/}; done
    [[ "$bin_dir" = /* ]] || bin_dir="./$bin_dir"
    bin_name=${bin_name:-${VCRYPT_BIN_NAME:-$default_name}}
    safe_bin_name "$bin_name" || die 'invalid executable name'
    dest="${bin_dir%/}/$bin_name"
}

check_destination() {
    local dir=$bin_dir link first=1
    case "$dir/" in */../*) die 'bin path contains a parent component' ;; esac
    while [[ "$dir" = */. ]]; do
        dir=${dir%/.}
        while [[ "$dir" = */ && "$dir" != / ]]; do dir=${dir%/}; done
    done
    while [[ -n "$dir" ]]; do
        if [[ -L "$dir" ]]; then
            case "$first:$host_os:$dir" in
                0:macos:/tmp|0:macos:/var|0:macos:/etc)
                    link=$(readlink "$dir" && printf '.') || die 'cannot read macOS system symlink'
                    link=${link%$'\n.'}
                    [[ "$link" = "private$dir" || "$link" = "/private$dir" ]] ||
                        die 'unexpected macOS system symlink target' ;;
                *) die 'bin directory or its parent is a symlink' ;;
            esac
        fi
        [[ ! -e "$dir" || -d "$dir" ]] || die 'bin path is not a directory'
        first=0
        [[ "$dir" = */* ]] || break
        dir=${dir%/*}
        while [[ "$dir" = */ && "$dir" != / ]]; do dir=${dir%/}; done
    done
    [[ ! -L "$dest" ]] || die 'destination is a symlink'
    [[ ! -e "$dest" || -f "$dest" ]] || die 'destination is not a regular file'
    [[ "$force" = 1 || ! -e "$dest" ]] || die 'destination exists (use --force to replace)'
}

latest_url() {
    case "$base" in
        */releases/download) printf '%s/latest/download/%s\n' "${base%/download}" "$LATEST_FILE" ;;
        *) printf '%s/%s\n' "$base" "$LATEST_FILE" ;;
    esac
}

download() {
    local code
    code=$(curl -q --globoff --proto '=https' --proto-redir '=https' \
        --location --max-redirs 5 --fail --silent --show-error \
        --connect-timeout 10 --max-time 180 --max-filesize "$3" \
        --output "$2" --write-out '%{http_code}' -- "$1") || die 'download failed'
    [[ "$code" = 200 && -s "$2" ]] || die 'download failed'
    [[ $(wc -c < "$2") -le "$3" ]] || die 'download exceeds size limit'
}

new_stage() {
    umask 077
    download_stage=$(mktemp -d -- "${TMPDIR:-/tmp}/vcrypt.XXXXXXXXXX")
    unset POSIXLY_CORRECT
    set +o posix
    case "$(uname -s)" in
        MINGW*|MSYS*|CYGWIN*) ;;
        *) ulimit -f 524352 ;;
    esac
}

hash_file() {
    local hash
    if command -v sha256sum >/dev/null 2>&1; then
        hash=$(sha256sum < "$1") || return 1
    elif command -v shasum >/dev/null 2>&1; then
        hash=$(shasum -a 256 < "$1") || return 1
    else
        return 1
    fi
    printf '%s\n' "${hash%% *}"
}

verify_digest() {
    local actual
    actual=$(hash_file "$1") || die 'cannot compute SHA-256'
    [[ "$actual" = "$2" ]] || die 'SHA-256 mismatch'
}

manifest_digest() {
    local row digest= pattern='^([a-fA-F0-9]{64}) [ *](.+)$'
    while IFS= read -r row || [[ -n "$row" ]]; do
        row=${row%$'\r'}
        if [[ "$row" =~ $pattern && "${BASH_REMATCH[2]}" = "$archive_name" ]]; then
            [[ -z "$digest" ]] || die 'duplicate archive digest'
            digest=${BASH_REMATCH[1]}
        fi
    done < "$download_stage/sums"
    [[ -n "$digest" ]] || die 'archive digest not found'
    printf '%s' "$digest" | tr 'A-F' 'a-f'
}

safe_entry() {
    local path=$1 pattern='^[a-zA-Z0-9._+-]+(/[a-zA-Z0-9._+-]+)*/?$'
    while [[ "$path" = ./* ]]; do path=${path#./}; done
    [[ -n "$path" || "$1" = ./ ]] || return 1
    [[ "$1" != -* && "$path" != -* ]] || return 1
    [[ "$1" = ./ || "$path" =~ $pattern ]] || return 1
    case "/$path/" in */../*|*/./*|*/-*) return 1 ;; esac
}

select_tar_member() {
    local names_out=$download_stage/names types_out=$download_stage/types
    local entry detail count=0 member= pipe_status=0
    tar -tzPf "$download_stage/archive" | head -c 4194305 > "$names_out" || pipe_status=$?
    [[ $(wc -c < "$names_out") -le 4194304 ]] || die 'archive listing exceeds size limit'
    [[ "$pipe_status" = 0 ]] || die 'cannot list archive'
    pipe_status=0
    tar -tvzPf "$download_stage/archive" | head -c 4194305 > "$types_out" || pipe_status=$?
    [[ $(wc -c < "$types_out") -le 4194304 ]] || die 'archive listing exceeds size limit'
    [[ "$pipe_status" = 0 ]] || die 'cannot list archive'

    while IFS= read -r entry; do
        IFS= read -r detail <&3 || die 'inconsistent archive listings'
        if [[ "$host_os" = windows ]]; then
            entry=${entry%$'\r'}
            detail=${detail%$'\r'}
        fi
        safe_entry "$entry" || die 'unsafe archive path (possible traversal)'
        case "$detail" in *' link to '*|*' -> '*) die 'archive contains a link' ;; esac
        case "$detail" in
            d*) ;;
            -*)
                if [[ "${entry##*/}" = "$archive_bin" ]]; then
                    [[ -z "$member" ]] || die 'ambiguous archive executable'
                    member=$entry
                fi ;;
            h*|l*) die 'archive contains a link' ;;
            *) die 'archive contains a link or special entry' ;;
        esac
        count=$((count + 1))
        [[ "$count" -le 10000 ]] || die 'too many archive entries'
    done < "$names_out" 3< "$types_out"
    [[ "$count" = "$(wc -l < "$types_out" | tr -d '[:space:]')" ]] || die 'inconsistent archive listings'
    [[ -n "$member" ]] || die 'executable not found in archive'
    printf '%s\n' "$member"
}

zip_tool() {
    local system_root=${SYSTEMROOT:-${SystemRoot:-}}
    if command -v unzip >/dev/null 2>&1; then
        zip_impl=unzip
        zip_bin=unzip
    elif command -v bsdtar >/dev/null 2>&1; then
        zip_impl=bsdtar
        zip_bin=bsdtar
    elif [[ "$(tar --version 2>/dev/null || true)" = bsdtar* ]]; then
        zip_impl=bsdtar
        zip_bin=tar
    elif [[ "$host_os" = windows && -n "$system_root" ]]; then
        zip_bin="$(cygpath -u -- "$system_root")/System32/tar.exe"
        [[ -x "$zip_bin" ]] || die 'ZIP releases require unzip, bsdtar, or Windows system tar'
        zip_impl=bsdtar
    else
        die 'ZIP releases require unzip, bsdtar, or Windows system tar'
    fi
}

select_zip_member_unzip() {
    local names_out=$download_stage/names info_out=$download_stage/types
    local entry count=0 member= pipe_status=0 line perm_first
    unzip -Z1 -- "$download_stage/archive" | head -c 4194305 > "$names_out" || pipe_status=$?
    [[ $(wc -c < "$names_out") -le 4194304 ]] || die 'archive listing exceeds size limit'
    [[ "$pipe_status" = 0 ]] || die 'cannot list archive'
    pipe_status=0
    unzip -Z -- "$download_stage/archive" | head -c 4194305 > "$info_out" || pipe_status=$?
    [[ $(wc -c < "$info_out") -le 4194304 ]] || die 'archive listing exceeds size limit'
    [[ "$pipe_status" = 0 ]] || die 'cannot list archive'

    while IFS= read -r entry; do
        entry=${entry%$'\r'}
        safe_entry "$entry" || die 'unsafe archive path (possible traversal)'
        if [[ "${entry##*/}" = "$archive_bin" && "$entry" != */ ]]; then
            [[ -z "$member" ]] || die 'ambiguous archive executable'
            member=$entry
        fi
        count=$((count + 1))
        [[ "$count" -le 10000 ]] || die 'too many archive entries'
    done < "$names_out"

    # Reject symlinks / special modes from `unzip -Z` permission column.
    local idx=0 total_lines
    total_lines=$(wc -l < "$info_out" | tr -d '[:space:]')
    while IFS= read -r line; do
        idx=$((idx + 1))
        if (( idx <= 2 || idx == total_lines )); then continue; fi
        line=${line%$'\r'}
        perm_first=${line:0:1}
        case "$perm_first" in
            l) die 'archive contains a link' ;;
            -|d|\?) ;;
            *) die 'archive contains a link or special entry' ;;
        esac
    done < "$info_out"

    [[ -n "$member" ]] || die 'executable not found in archive'
    printf '%s\n' "$member"
}

select_zip_member_bsdtar() {
    local names_out=$download_stage/names types_out=$download_stage/types
    local entry detail count=0 member= pipe_status=0
    "$zip_bin" -tPf "$download_stage/archive" | head -c 4194305 > "$names_out" || pipe_status=$?
    [[ $(wc -c < "$names_out") -le 4194304 ]] || die 'archive listing exceeds size limit'
    [[ "$pipe_status" = 0 ]] || die 'cannot list archive'
    pipe_status=0
    "$zip_bin" -tvPf "$download_stage/archive" | head -c 4194305 > "$types_out" || pipe_status=$?
    [[ $(wc -c < "$types_out") -le 4194304 ]] || die 'archive listing exceeds size limit'
    [[ "$pipe_status" = 0 ]] || die 'cannot list archive'

    while IFS= read -r entry; do
        IFS= read -r detail <&3 || die 'inconsistent archive listings'
        entry=${entry%$'\r'}
        detail=${detail%$'\r'}
        safe_entry "$entry" || die 'unsafe archive path (possible traversal)'
        case "$detail" in *' link to '*|*' -> '*) die 'archive contains a link' ;; esac
        case "$detail" in
            d*) ;;
            -*)
                if [[ "${entry##*/}" = "$archive_bin" ]]; then
                    [[ -z "$member" ]] || die 'ambiguous archive executable'
                    member=$entry
                fi ;;
            h*|l*) die 'archive contains a link' ;;
            *) die 'archive contains a link or special entry' ;;
        esac
        count=$((count + 1))
        [[ "$count" -le 10000 ]] || die 'too many archive entries'
    done < "$names_out" 3< "$types_out"
    [[ "$count" = "$(wc -l < "$types_out" | tr -d '[:space:]')" ]] || die 'inconsistent archive listings'
    [[ -n "$member" ]] || die 'executable not found in archive'
    printf '%s\n' "$member"
}

extract_payload() (
    cd -- "$download_stage"
    local member pipe_status=0
    if [[ "$ext" = zip ]]; then
        zip_tool
        if [[ "$zip_impl" = unzip ]]; then
            member=$(select_zip_member_unzip) || exit 1
            unzip -p -- archive "$member" | head -c 134217729 > payload || pipe_status=$?
        else
            member=$(select_zip_member_bsdtar) || exit 1
            "$zip_bin" -xOPf archive -- "$member" | head -c 134217729 > payload || pipe_status=$?
        fi
    else
        member=$(select_tar_member) || exit 1
        tar -xOPzf archive -- "$member" | head -c 134217729 > payload || pipe_status=$?
    fi
    if [[ $(wc -c < payload) -gt 134217728 ]]; then
        rm -f -- payload
        die 'executable exceeds size limit'
    fi
    [[ "$pipe_status" = 0 ]] || { rm -f -- payload; die 'cannot extract executable'; }
    [[ -s payload ]] || { rm -f -- payload; die 'empty archive executable'; }
)

extract_verified_payload() {
    verify_digest "$download_stage/archive" "$1" || exit 1
    extract_payload
}

install_payload() {
    check_destination
    mkdir -p -- "$bin_dir"
    install_stage=$(mktemp -d -- "${bin_dir%/}/.vcrypt.XXXXXXXXXX")
    install -m 755 -- "$1" "$install_stage/payload"
    check_destination
    if [[ "$force" = 1 ]]; then
        mv -f -- "$install_stage/payload" "$dest"
    else
        mv -n -- "$install_stage/payload" "$dest"
        [[ ! -e "$install_stage/payload" ]] || die 'destination already exists'
    fi
    printf 'Installed %s\n' "$dest"
}

test_tar_rejection() {
    local digest error
    printf '%b' "$1" > "$download_stage/archive"
    digest=$(hash_file "$download_stage/archive") || die 'cannot hash archive fixture'
    if error=$( (extract_verified_payload "$digest") 2>&1); then
        die "archive self-test expected rejection: $2"
    fi
    [[ "$error" = *"$2"* && ! -e "$download_stage/payload" ]] || die "archive self-test failed: $error"
}

test_zip_archive() {
    local digest error
    printf '%b' "$1" > "$download_stage/archive"
    digest=$(hash_file "$download_stage/archive") || die 'cannot hash archive fixture'
    rm -f -- "$download_stage/payload"
    if error=$( (ext=zip; archive_bin=sample; extract_verified_payload "0000000000000000000000000000000000000000000000000000000000000000") 2>&1); then
        die 'ZIP checksum self-test failed'
    fi
    [[ "$error" = 'SHA-256 mismatch' && ! -e "$download_stage/payload" ]] || die 'ZIP checksum self-test failed'
    if error=$( (ext=zip; archive_bin=sample; extract_verified_payload "$digest") 2>&1); then
        if [[ -n "$2" ]]; then
            die "archive self-test expected rejection: $2"
        fi
    else
        if [[ -n "$2" ]]; then
            [[ "$error" = *"$2"* && ! -e "$download_stage/payload" ]] || die "archive self-test failed: $error"
        else
            die "archive self-test failed: $error"
        fi
    fi
    if [[ -z "$2" ]]; then
        verify_digest "$download_stage/payload" '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'
        rm -- "$download_stage/payload"
    fi
}

self_test() {
    host_platform
    new_stage
    local hello_digest='2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'
    local archive_digest error
    ext=tar.gz archive_bin=sample
    printf '%b' "$TEST_TAR_GOOD" > "$download_stage/archive"
    if error=$( (extract_verified_payload "wrong") 2>&1); then die 'checksum self-test failed'; fi
    [[ "$error" = 'SHA-256 mismatch' && ! -e "$download_stage/payload" ]] || die 'checksum self-test failed'
    archive_digest=$(hash_file "$download_stage/archive") || die 'cannot hash archive fixture'
    extract_verified_payload "$archive_digest"
    verify_digest "$download_stage/payload" "$hello_digest"
    rm -- "$download_stage/payload"
    test_tar_rejection "$TEST_TAR_TRAVERSAL" 'unsafe archive path'
    test_tar_rejection "$TEST_TAR_ABSOLUTE" 'unsafe archive path'
    test_tar_rejection "$TEST_TAR_LINK" 'archive contains a link'
    test_tar_rejection "$TEST_TAR_HARDLINK" 'archive contains a link'
    test_tar_rejection "$TEST_TAR_DASH" 'unsafe archive path'

    # Exercise destination symlink guard offline.
    mkdir -p "$download_stage/real"
    ln -s real "$download_stage/symlink_bin"
    if error=$( (bin_dir="$download_stage/symlink_bin" dest="$download_stage/symlink_bin/vcrypt" force=1 check_destination) 2>&1); then
        die 'symlink destination self-test expected rejection'
    fi
    [[ "$error" = *'symlink'* ]] || die "symlink destination self-test failed: $error"

    if command -v unzip >/dev/null 2>&1 || command -v bsdtar >/dev/null 2>&1 || [[ "$(tar --version 2>/dev/null || true)" = bsdtar* ]] || [[ "$host_os" = windows ]]; then
        test_zip_archive "$TEST_ZIP_GOOD" ''
        test_zip_archive "$TEST_ZIP_TRAVERSAL" 'unsafe archive path'
        test_zip_archive "$TEST_ZIP_ABSOLUTE" 'unsafe archive path'
        test_zip_archive "$TEST_ZIP_LINK" 'archive contains a link'
        test_zip_archive "$TEST_ZIP_DASH" 'unsafe archive path'
        printf 'Self-test passed (SHA-256, tar.gz, ZIP, and destination symlink guards)\n'
    else
        printf 'Self-test passed (SHA-256, tar.gz, and destination symlink guards; ZIP skipped: unzip/bsdtar unavailable)\n'
    fi
}

arg_value() { [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || die "missing value for $1"; }

version= arch= os= base= bin_dir= bin_name= check=0 force=0 self=0 libc_set=0 libc=
while [[ $# -gt 0 ]]; do
    case "$1" in
        --help|-h) usage; exit 0 ;;
        --check|--dry-run) check=1; shift ;;
        --self-test) self=1; shift ;;
        --force) force=1; shift ;;
        --version) arg_value "$@"; version=$2; shift 2 ;;
        --arch) arg_value "$@"; arch=$2; shift 2 ;;
        --os) arg_value "$@"; os=$2; shift 2 ;;
        --libc)
            [[ $# -ge 2 && "$2" != --* ]] || die 'missing value for --libc'
            libc=$2; libc_set=1; shift 2 ;;
        --base-url) arg_value "$@"; base=$2; shift 2 ;;
        --install-dir|--bin-dir) arg_value "$@"; bin_dir=$2; shift 2 ;;
        --bin-name) arg_value "$@"; bin_name=$2; shift 2 ;;
        *) die "unknown option: $1" ;;
    esac
done

if [[ "$self" = 1 ]]; then
    [[ "$check" = 0 ]] || die 'use either --check or --self-test'
    self_test
    exit 0
fi

host_platform
base=${base:-${VCRYPT_BASE_URL:-$RELEASE_BASE}}
validate_base "$base"
while [[ "$base" = */ ]]; do base=${base%/}; done

os=${os:-${VCRYPT_OS:-$host_os}}
case "$os" in
    linux|macos) ext=tar.gz ;;
    windows) ext=zip ;;
    *) die 'unsupported release OS' ;;
esac

# CPU selection precedence: --arch flag > ARCH > VCRYPT_ARCH > host detection.
arch=${arch:-${ARCH:-${VCRYPT_ARCH:-}}}
if [[ -z "$arch" ]]; then arch=$(uname -m); fi
case "$arch" in
    x86_64|x64|amd64|AMD64|X64) cpu=x86_64 ;;
    aarch64|arm64|ARM64) cpu=aarch64 ;;
    i686|i386|x86|386|amd32|X86) cpu=i686 ;;
    armv7l|armv7|armhf|arm32|arm|ARM) cpu=armv7l ;;
    *) die 'unsupported release architecture' ;;
esac
case "$cpu" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    i686) arch=amd32 ;;
    armv7l) arch=arm32 ;;
esac

if [[ "$libc_set" = 0 ]]; then
    libc=${VCRYPT_LIBC-$DEFAULT_LINUX_LIBC}
fi
case "$libc" in glibc|musl|'') ;; *) die 'unsupported release libc' ;; esac
if [[ "$os" != linux ]]; then libc=; fi
suffix=${libc:+-$libc}
target="$os-$arch$suffix"
if [[ -n "$RELEASE_TARGETS" && " $RELEASE_TARGETS " != *" $target "* ]]; then
    die "unsupported release target: $target"
fi

archive_bin=$ARCHIVE_BIN
if [[ "$os" = windows && "$archive_bin" != *.[Ee][Xx][Ee] ]]; then
    archive_bin="$archive_bin.exe"
fi
resolve_destination "$archive_bin"

version=${version:-${VCRYPT_VERSION:-$RELEASE_VERSION}}

resolve_archive() {
    archive_name="${RELEASE_NAME}-${version}-${target}.${ext}"
    asset_name "$archive_name" || die 'invalid archive filename'
}

if [[ "$version" != latest ]]; then
    version=${version#v}
    asset_name "$version" || die 'invalid release version'
fi

if [[ "$check" = 1 ]]; then
    resolve_archive
    if [[ "$version" = latest ]]; then
        printf 'Version lookup: %s (offline; latest unresolved)\n' "$(latest_url)"
    fi
    printf 'Target: %s\nArchive: %s/v%s/%s\nDestination: %s\n' "$target" "$base" "$version" "$archive_name" "$dest"
    exit 0
fi

check_destination
new_stage
if [[ "$version" = latest ]]; then
    download "$(latest_url)" "$download_stage/latest" 1024
    version=
    {
        IFS= read -r version || [[ -n "$version" ]] || die 'empty latest version'
        extra=
        if IFS= read -r extra || [[ -n "$extra" ]]; then die 'invalid latest version file'; fi
    } < "$download_stage/latest"
    version=${version%$'\r'}
    version=${version#v}
    asset_name "$version" && [[ "$version" != latest ]] || die 'invalid latest version'
fi

resolve_archive
release_url="$base/v$version"
download "$release_url/$CHECKSUMS_FILE" "$download_stage/sums" 1048576
expected=$(manifest_digest)
download "$release_url/$archive_name" "$download_stage/archive" 268435456
extract_verified_payload "$expected"
install_payload "$download_stage/payload"
