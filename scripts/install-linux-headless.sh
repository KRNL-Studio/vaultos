#!/usr/bin/env bash
# Usage: ./install.sh [--prefix DIR] [--enable-service] [--enable-health] [--enable-linger]
#        ./install.sh [--prefix DIR] --uninstall
#
# Installs the six tools in DIR (default ~/.local/bin) and user units under
# XDG_CONFIG_HOME. Nothing starts unless requested. --enable-linger lets the
# user manager run without a login. Uninstall leaves vault data and linger alone.
set -euo pipefail
die() { echo "install.sh: $*" >&2; exit 1; }

prefix="$HOME/.local/bin"
enable=0 health=0 linger=0 uninstall=0
while (($#)); do
  case "$1" in
    --prefix) (($# > 1)) || die "missing binary directory"; prefix=${2%/}; shift ;;
    --enable-service) enable=1 ;;
    --enable-health) health=1 ;;
    --enable-linger) linger=1 ;;
    --uninstall) uninstall=1 ;;
    --help|-h) sed -n '2,7s/^# *//p' "$0"; exit ;;
    *) die "unknown option: $1" ;;
  esac
  shift
done
[[ $(uname -s) == Linux ]] || die "requires Linux"
(( !uninstall || !(enable || health || linger) )) || die "cannot combine --uninstall and --enable-*"
config=${XDG_CONFIG_HOME:-}
[[ $config == /* ]] || config="$HOME/.config"
data=${VAULTOS_DATA_DIR:-"$config/VaultOS-Preview"}
for dir in "$prefix" "$config" "$data"; do
  [[ $dir == /* && $dir != / ]] || die "expected an absolute directory"
  case $dir in *[\"\\\$%[:cntrl:]]*) die "unsafe character in systemd path" ;; esac
done
src=$(cd "$(dirname "$0")" && pwd)
units="$config/systemd/user"
daemon="$units/vaultosd.service"
marker="# VaultOS headless: $prefix"
tools=(vaultos vaultosd vaultos-agent vaultos-mcp vaultos-ssh-sign vaultos-browser)
files=(vaultosd.service vaultos-health.service vaultos-health.timer)

# A shared bin directory can contain unrelated programs and installations.
for file in "${files[@]}"; do
  path="$units/$file"
  if [[ -e $path || -L $path ]]; then
    [[ -f $path && ! -L $path && $(head -n1 "$path") == "$marker" ]] || die "unmanaged unit or different prefix: $file"
  fi
done

if ((uninstall)); then
  [[ -f $daemon ]] || exit 0
  [[ ! -L $daemon.d && ! -L $config/vaultos-headless ]] || die "refusing to remove credentials through a symlink"
  systemctl --user disable --now vaultos-health.timer vaultosd.service
  systemctl --user stop vaultos-health.service
  rm -f "$daemon.d/50-vaultos-auto-unlock.conf" "$config/vaultos-headless/"{vaultos-password,vaultos-password.cred}
  for file in "${files[@]}"; do rm -f "$units/$file"; done
  for tool in "${tools[@]}"; do
    if [[ ! -L $prefix/$tool ]]; then rm -f "$prefix/$tool"; fi
  done
  systemctl --user daemon-reload
  exit 0
fi

if [[ -f $daemon ]]; then
  grep -Fxq "Environment=\"VAULTOS_DATA_DIR=$data\"" "$daemon" || die "existing unit uses a different VAULTOS_DATA_DIR"
fi
for tool in "${tools[@]}"; do
  [[ -x $src/$tool ]] || die "missing $tool in package"
  if [[ -e $prefix/$tool || -L $prefix/$tool ]]; then
    [[ -f $daemon && -f $prefix/$tool && ! -L $prefix/$tool ]] || die "refusing to overwrite $prefix/$tool"
  fi
done
mkdir -p "$prefix" "$units"
stage=$(mktemp -d "$units/.vaultos-XXXXXX")
bins=$(mktemp -d "$prefix/.vaultos-XXXXXX")
trap 'rm -rf "$stage" "$bins"' EXIT

cat > "$stage/vaultosd.service" <<UNIT
$marker
[Unit]
Description=VaultOS headless owner
StartLimitIntervalSec=120
StartLimitBurst=3

[Service]
Type=exec
Environment="VAULTOS_DATA_DIR=$data"
ExecStart="$prefix/vaultosd"
Restart=on-failure
RestartSec=10
UMask=0077
NoNewPrivileges=yes

[Install]
WantedBy=default.target
UNIT

cat > "$stage/vaultos-health.service" <<UNIT
$marker
[Unit]
Description=Check VaultOS health

[Service]
Type=oneshot
Environment="VAULTOS_DATA_DIR=$data"
EnvironmentFile=-%E/vaultos-headless/health.env
ExecStart="$prefix/vaultos" status --check --alert
SuccessExitStatus=3 4 5 6
UMask=0077
NoNewPrivileges=yes
UNIT

cat > "$stage/vaultos-health.timer" <<UNIT
$marker
[Unit]
Description=Check VaultOS every five minutes

[Timer]
OnStartupSec=5min
OnUnitActiveSec=5min
AccuracySec=1s

[Install]
WantedBy=timers.target
UNIT

for tool in "${tools[@]}"; do
  install -m 0755 "$src/$tool" "$bins/$tool"
  mv -f "$bins/$tool" "$prefix/$tool"
done
for file in "${files[@]}"; do mv -f "$stage/$file" "$units/$file"; done
echo "Installed VaultOS tools in $prefix and user units in $units"
if ((linger)); then loginctl enable-linger "$(id -un)"; fi
if ((enable || health)); then systemctl --user daemon-reload; fi
if ((enable)); then systemctl --user enable --now vaultosd.service; fi
if ((health)); then systemctl --user enable --now vaultos-health.timer; fi
echo "Next, run \"$prefix/vaultos\" server setup to check this server and finish enrollment."
