#!/usr/bin/env bash
# WebCheck Pro 3 – remove the standalone Linux install.
#
#   sudo ./deploy/linux/uninstall.sh            # remove services, venv, wrapper; KEEP data + config
#   sudo ./deploy/linux/uninstall.sh --purge    # also delete /etc/webcheck-pro, /var/lib/webcheck-pro
#                                               # and the system user (irreversible: back up first!)
set -euo pipefail

PREFIX=/opt/webcheck-pro
CONF_DIR=/etc/webcheck-pro
STATE_DIR=/var/lib/webcheck-pro
UNIT_DIR=/etc/systemd/system
SVC_USER=webcheck-pro
PURGE=0

case "${1:-}" in
    --purge) PURGE=1 ;;
    -h|--help) sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    "") ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
esac
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }

if command -v systemctl >/dev/null 2>&1; then
    log "stopping and disabling services"
    for unit in $(systemctl list-units --all --plain --no-legend 'webcheck-pro*' | awk '{print $1}'); do
        systemctl disable --quiet --now "${unit}" 2>/dev/null || true
    done
    systemctl disable --quiet --now webcheck-pro-backup.timer webcheck-pro.target 2>/dev/null || true
    for unit in webcheck-pro.target webcheck-pro-api.service webcheck-pro-worker@.service \
                webcheck-pro-scheduler.service webcheck-pro-backup.service webcheck-pro-backup.timer; do
        rm -f -- "${UNIT_DIR:?}/${unit}"
    done
    rm -rf -- "${UNIT_DIR:?}/webcheck-pro.target.wants"
    systemctl daemon-reload
    systemctl reset-failed 'webcheck-pro*' 2>/dev/null || true
fi

log "removing ${PREFIX} and the admin wrapper"
rm -rf -- "${PREFIX:?}"
rm -f -- /usr/local/sbin/webcheck-pro-admin

if [ "${PURGE}" -eq 1 ]; then
    log "purging configuration, data and the ${SVC_USER} user"
    rm -rf -- "${CONF_DIR:?}" "${STATE_DIR:?}"
    if id -u "${SVC_USER}" >/dev/null 2>&1; then
        userdel "${SVC_USER}" 2>/dev/null || true
    fi
    if getent group "${SVC_USER}" >/dev/null; then
        groupdel "${SVC_USER}" 2>/dev/null || true
    fi
else
    log "kept ${CONF_DIR} (config, master.key) and ${STATE_DIR} (database, backups); use --purge to delete"
fi
log "done"
