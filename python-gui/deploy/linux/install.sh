#!/usr/bin/env bash
# WebCheck Pro 3 – standalone Linux server install (systemd). Idempotent: re-run to upgrade.
#
#   sudo ./deploy/linux/install.sh [options]
#
# Layout:
#   /opt/webcheck-pro            virtualenv (application + dependencies)
#   /etc/webcheck-pro            config.toml, master.key, webcheck-pro.env (secrets/env overrides)
#   /var/lib/webcheck-pro        WCP_HOME: data/ (SQLite DB, backups), cache/, logs/; config -> /etc/webcheck-pro
#   /etc/systemd/system          webcheck-pro-api, webcheck-pro-worker@N, webcheck-pro-scheduler,
#                                webcheck-pro-backup.{service,timer}, webcheck-pro.target
#
# Options:
#   --source DIR        python-gui source tree or a built wheel file (default: this checkout)
#   --python EXE        Python 3.11+ interpreter used to create the venv (default: python3)
#   --workers N         number of worker instances to enable (default: 2)
#   --database-url URL  store this database URL in webcheck-pro.env (e.g. PostgreSQL; default SQLite)
#   --admin-user NAME   create this admin user on first install (password read from WCP_ADMIN_PASSWORD
#                       in the environment, or prompted)
#   --with-gui          also install PySide6 (desktop GUI) into the venv
#   --no-backup-timer   do not enable the daily backup timer
#   --no-start          install and enable, but do not (re)start services
#   -h, --help          show this help
set -euo pipefail

PREFIX=/opt/webcheck-pro
CONF_DIR=/etc/webcheck-pro
STATE_DIR=/var/lib/webcheck-pro
UNIT_DIR=/etc/systemd/system
SVC_USER=webcheck-pro
ENV_FILE="${CONF_DIR}/webcheck-pro.env"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PYTHON=python3
WORKERS=2
DATABASE_URL=""
ADMIN_USER=""
WITH_GUI=0
BACKUP_TIMER=1
START=1

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
    case "$1" in
        --source) SOURCE="${2:?--source needs a value}"; shift 2 ;;
        --python) PYTHON="${2:?--python needs a value}"; shift 2 ;;
        --workers) WORKERS="${2:?--workers needs a value}"; shift 2 ;;
        --database-url) DATABASE_URL="${2:?--database-url needs a value}"; shift 2 ;;
        --admin-user) ADMIN_USER="${2:?--admin-user needs a value}"; shift 2 ;;
        --with-gui) WITH_GUI=1; shift ;;
        --no-backup-timer) BACKUP_TIMER=0; shift ;;
        --no-start) START=0; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (see --help)" ;;
    esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo $0)"
case "${WORKERS}" in ''|*[!0-9]*) die "--workers must be a number" ;; esac
command -v systemctl >/dev/null 2>&1 || die "systemd (systemctl) is required; use Docker otherwise"
command -v "${PYTHON}" >/dev/null 2>&1 || die "${PYTHON} not found (install python3 >= 3.11 and python3-venv)"
"${PYTHON}" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
    || die "Python 3.11+ required, found $("${PYTHON}" -V 2>&1)"
"${PYTHON}" -c 'import venv, ensurepip' 2>/dev/null \
    || die "the venv module is missing (Debian/Ubuntu: apt install python3-venv)"
[ -e "${SOURCE}" ] || die "source not found: ${SOURCE}"

# ------------------------------------------------------------------ user & dirs --
if ! getent group "${SVC_USER}" >/dev/null; then
    log "creating system group ${SVC_USER}"
    groupadd --system "${SVC_USER}"
fi
if ! id -u "${SVC_USER}" >/dev/null 2>&1; then
    log "creating system user ${SVC_USER}"
    useradd --system --gid "${SVC_USER}" --home-dir "${STATE_DIR}" --no-create-home \
            --shell /usr/sbin/nologin --comment "WebCheck Pro" "${SVC_USER}"
fi

install -d -m 0700 -o "${SVC_USER}" -g "${SVC_USER}" "${CONF_DIR}" "${STATE_DIR}"
# WCP_HOME=/var/lib/webcheck-pro keeps its config below <home>/config -> point that at /etc.
if [ ! -L "${STATE_DIR}/config" ]; then
    if [ -d "${STATE_DIR}/config" ]; then
        log "moving existing ${STATE_DIR}/config into ${CONF_DIR}"
        cp -a -n "${STATE_DIR}/config/." "${CONF_DIR}/"
        mv "${STATE_DIR}/config" "${STATE_DIR}/config.migrated.$(date +%s)"
    fi
    ln -s "${CONF_DIR}" "${STATE_DIR}/config"
fi

if [ ! -f "${ENV_FILE}" ]; then
    log "writing ${ENV_FILE}"
    umask 027
    cat > "${ENV_FILE}" <<EOF
# WebCheck Pro service environment (systemd EnvironmentFile; KEY=value, one per line, no quotes needed).
# Readable by root and the ${SVC_USER} group only. Any setting: WCP__<SECTION>__<KEY>=value.
WCP_HOME=${STATE_DIR}
WCP__GENERAL__LOCAL_MODE=false
WCP_API_HOST=127.0.0.1
WCP_API_PORT=8765
WCP_LOG_LEVEL=INFO
# PostgreSQL (recommended for several workers): postgresql+psycopg://user:password@host:5432/dbname
WCP_DATABASE_URL=${DATABASE_URL}
# Protect master.key with a passphrase (then it must be set here for every service):
# WCP_MASTER_PASSPHRASE=
# Contact for outbound API requests (NVD, SEC EDGAR, ...):
# WCP_HTTP_CONTACT=https://example.org/security-contact
EOF
    umask 022
elif [ -n "${DATABASE_URL}" ]; then
    log "updating WCP_DATABASE_URL in ${ENV_FILE}"
    tmp="$(mktemp "${CONF_DIR}/.env.XXXXXX")"
    grep -v '^WCP_DATABASE_URL=' "${ENV_FILE}" > "${tmp}" || true
    printf 'WCP_DATABASE_URL=%s\n' "${DATABASE_URL}" >> "${tmp}"
    mv -f "${tmp}" "${ENV_FILE}"
fi
chown root:"${SVC_USER}" "${ENV_FILE}"
chmod 0640 "${ENV_FILE}"

# ----------------------------------------------------------------------- venv --
if [ ! -x "${PREFIX}/bin/python" ]; then
    log "creating virtualenv ${PREFIX}"
    "${PYTHON}" -m venv "${PREFIX}"
fi
PIP=("${PREFIX}/bin/python" -m pip --disable-pip-version-check)
"${PIP[@]}" install --quiet --upgrade pip setuptools wheel

if [ -d "${SOURCE}" ]; then
    REQ_DIR="${SOURCE}"
else
    REQ_DIR="${SCRIPT_DIR}/../.."
fi
log "installing dependencies"
if [ "${WITH_GUI}" -eq 1 ]; then
    "${PIP[@]}" install --quiet -r "${REQ_DIR}/requirements.txt"
else
    "${PIP[@]}" install --quiet -r "${REQ_DIR}/requirements-server.txt"
fi
log "installing WebCheck Pro from ${SOURCE}"
"${PIP[@]}" install --quiet --no-deps --upgrade --force-reinstall "${SOURCE}"
install -d -m 0755 "${PREFIX}/share/doc"
if [ -f "${REQ_DIR}/docs/INSTALL.md" ]; then
    install -m 0644 "${REQ_DIR}/docs/INSTALL.md" "${PREFIX}/share/doc/INSTALL.md"
fi

# ------------------------------------------------------------ init + migrate --
load_env() {
    # Read KEY=value lines literally (no shell expansion: passwords may contain $ or quotes).
    local line
    while IFS= read -r line || [ -n "${line}" ]; do
        case "${line}" in
            ''|'#'*) continue ;;
            [A-Za-z_]*=*) export "${line?}" ;;
        esac
    done < "${ENV_FILE}"
}
as_service() {
    # Run the CLI as the service user with the service environment.
    ( load_env; cd "${STATE_DIR}" && runuser -u "${SVC_USER}" -- "$@" )
}
log "initialising configuration, master key and database schema"
if [ -n "${ADMIN_USER}" ]; then
    if [ -z "${WCP_ADMIN_PASSWORD:-}" ]; then
        read -r -s -p "Password for admin user ${ADMIN_USER}: " WCP_ADMIN_PASSWORD; echo
        [ -n "${WCP_ADMIN_PASSWORD}" ] || die "empty password"
    fi
    export WCP_ADMIN_PASSWORD
    as_service "${PREFIX}/bin/webcheck-pro" init --admin-user "${ADMIN_USER}" --password-env WCP_ADMIN_PASSWORD
    unset WCP_ADMIN_PASSWORD
else
    as_service "${PREFIX}/bin/webcheck-pro" init --no-admin
fi
as_service "${PREFIX}/bin/webcheck-pro" migrate

# Admin wrapper: the platform CLI as the service user with the service environment.
ADMIN_WRAPPER=/usr/local/sbin/webcheck-pro-admin
cat > "${ADMIN_WRAPPER}" <<EOF
#!/bin/sh
# Generated by WebCheck Pro install.sh – run the platform CLI as ${SVC_USER}.
set -eu
[ "\$(id -u)" -eq 0 ] || { echo "run as root: sudo webcheck-pro-admin ..." >&2; exit 1; }
while IFS= read -r line || [ -n "\$line" ]; do
    case "\$line" in ''|'#'*) continue ;; [A-Za-z_]*=*) export "\$line" ;; esac
done < "${ENV_FILE}"
cd "${STATE_DIR}"
exec runuser -u "${SVC_USER}" -- "${PREFIX}/bin/webcheck-pro" "\$@"
EOF
chmod 0755 "${ADMIN_WRAPPER}"

# -------------------------------------------------------------------- systemd --
log "installing systemd units"
for unit in webcheck-pro.target webcheck-pro-api.service webcheck-pro-worker@.service \
            webcheck-pro-scheduler.service webcheck-pro-backup.service webcheck-pro-backup.timer; do
    install -m 0644 "${SCRIPT_DIR}/systemd/${unit}" "${UNIT_DIR}/${unit}"
done
systemctl daemon-reload
systemctl enable --quiet webcheck-pro.target webcheck-pro-api.service webcheck-pro-scheduler.service
# enable workers 1..N, disable any higher instances left from an earlier install
for unit in $(systemctl list-units --all --plain --no-legend 'webcheck-pro-worker@*.service' | awk '{print $1}'); do
    n="${unit#webcheck-pro-worker@}"; n="${n%.service}"
    case "${n}" in ''|*[!0-9]*) continue ;; esac
    if [ "${n}" -gt "${WORKERS}" ]; then
        systemctl disable --quiet --now "${unit}" || true
    fi
done
i=1
while [ "${i}" -le "${WORKERS}" ]; do
    systemctl enable --quiet "webcheck-pro-worker@${i}.service"
    i=$((i + 1))
done
if [ "${BACKUP_TIMER}" -eq 1 ]; then
    systemctl enable --quiet webcheck-pro-backup.timer
else
    systemctl disable --quiet webcheck-pro-backup.timer 2>/dev/null || true
fi

if [ "${START}" -eq 1 ]; then
    log "(re)starting services"
    systemctl restart webcheck-pro.target webcheck-pro-api.service webcheck-pro-scheduler.service
    i=1
    while [ "${i}" -le "${WORKERS}" ]; do
        systemctl restart "webcheck-pro-worker@${i}.service"
        i=$((i + 1))
    done
    if [ "${BACKUP_TIMER}" -eq 1 ]; then
        systemctl start webcheck-pro-backup.timer
    fi
fi

log "done. API: http://127.0.0.1:8765/api/v1/health  (status: systemctl status 'webcheck-pro-*')"
log "admin CLI (runs as ${SVC_USER} with the service environment): sudo webcheck-pro-admin --help"
