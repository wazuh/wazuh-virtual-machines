#!/bin/bash
# Removes the indexer data the image build created, so every VM deployed from the AMI or OVA starts
# from what the packages install, and creates the rest on its first boot.
#
# On its first start, the content manager of the indexer runs a CTI sync. It creates the Security
# Analytics detectors and their Alerting monitors, loads the threat intelligence indices and
# schedules its jobs. The sync takes minutes, and an index deleted while it runs comes back. Left
# in the image, the monitors run on the first boot before the event data streams exist and log
# IndexNotFoundException errors.
#
# Usage: clean-build-indices.sh [--no-wait]
#   Without --no-wait, waits for the first sync to end before deleting anything.
#   --no-wait: deletes and checks right away, for a run after an earlier one already waited.
#
# Must run as root with the indexer running. Every request uses the admin certificate: it is the
# only identity allowed to delete system indices such as .opendistro-alerting-config.
#
# Exits non-zero, naming what is left, if any of these indices is still there.

set -euo pipefail

INDEXER_URL="https://127.0.0.1:9200"
ADMIN_CERT="/etc/wazuh-indexer/certs/admin.pem"
ADMIN_KEY="/etc/wazuh-indexer/certs/admin-key.pem"

# The content manager writes this job document once it has started its first sync, and holds
# this lock document while a sync runs.
SYNC_JOB_DOC=".wazuh-content-manager-jobs/_doc/wazuh-catalog-sync-job"
SYNC_LOCK_DOC=".wazuh-content-manager-resource-locks/_doc/catalog-sync"
SYNC_TIMEOUT_SECONDS=3600
CHECK_INTERVAL_SECONDS=10
# A failed sync is retried right away, so the lock must stay free for some checks in a row.
IDLE_CHECKS=3

# The audit log is recreated by every audited request, this script's included: it is left out of
# the final check.
AUDIT_DATA_STREAM="security-auditlogs"

BUILD_INDICES=(
    "wazuh-*"
    ".wazuh-cti-consumers"
    ".wazuh-threatintel-vulnerabilities-*"
    ".wazuh-settings"
    ".wazuh-content-manager-jobs"
    # Detectors (Security Analytics) and their monitors (Alerting) go together, so no monitor is
    # left without its detector.
    ".opensearch-sap-detectors-config"
    ".opensearch-sap-pre-packaged-rules-config"
    ".opensearch-sap-*-detectors-queries-*"
    ".opensearch-sap-*-alerts*"
    ".opensearch-sap-*-findings*"
    ".opendistro-alerting-config"
    ".opendistro-alerting-alert*"
    ".opensearch-alerting-config-lock"
    ".opensearch-alerting-finding*"
    # Left by the jobs and index policies that ran during the build.
    ".opendistro-job-scheduler-lock"
    ".opendistro-ism-managed-index-history-*"
)

# The indexer answers HTTP 429 for a moment while its memory is nearly full, as it is during the
# first sync with the default heap of the build: such a request is sent again.
BUSY_RETRIES=24
BUSY_RETRY_SECONDS=5

# Sends one request to the indexer and prints the HTTP code, 000 if the indexer did not answer.
# A 429 is retried every BUSY_RETRY_SECONDS, up to BUSY_RETRIES times.
# The body goes to the file given as third argument, or is dropped.
request() {
    local code tries=0
    while :; do
        code=$(curl -s -k --cert "${ADMIN_CERT}" --key "${ADMIN_KEY}" -o "${3:-/dev/null}" -w '%{http_code}' \
            -X "$1" "${INDEXER_URL}/$2" || true)
        if [ "${code}" != "429" ] || [ "${tries}" -ge "${BUSY_RETRIES}" ]; then
            break
        fi
        tries=$((tries + 1))
        sleep "${BUSY_RETRY_SECONDS}"
    done
    printf '%s' "${code}"
}

wait_for_content_sync() {
    local start=${SECONDS} reported=${SECONDS} idle=0 job lock
    echo "Waiting for the first content sync of the indexer to end"
    while [ "${idle}" -lt "${IDLE_CHECKS}" ]; do
        if [ $((SECONDS - start)) -ge "${SYNC_TIMEOUT_SECONDS}" ]; then
            echo "ERROR: the content sync did not end in ${SYNC_TIMEOUT_SECONDS} seconds" >&2
            exit 1
        fi
        job=$(request GET "${SYNC_JOB_DOC}")
        lock=$(request GET "${SYNC_LOCK_DOC}")
        if [ "${job}" = "200" ] && [ "${lock}" = "404" ]; then
            idle=$((idle + 1))
        else
            idle=0
        fi
        # A line every minute, so the SSH session of the build is never idle.
        if [ $((SECONDS - reported)) -ge 60 ]; then
            echo "  $((SECONDS - start)) s: sync job HTTP ${job}, sync lock HTTP ${lock}"
            reported=${SECONDS}
        fi
        sleep "${CHECK_INTERVAL_SECONDS}"
    done
    echo "The content sync ended after $((SECONDS - start)) s"
}

delete_build_indices() {
    local target code
    for target in "_data_stream/*" "${BUILD_INDICES[@]}"; do
        code=$(request DELETE "${target}")
        if [ "${code}" != "200" ] && [ "${code}" != "404" ]; then
            echo "ERROR: deleting ${target} returned HTTP ${code}" >&2
            exit 1
        fi
    done
}

# Fails if any index of the list, or any data stream but the audit log, is still there.
check_build_indices() {
    local patterns body left code
    body=$(mktemp)
    patterns=$(IFS=,; echo "${BUILD_INDICES[*]}")
    code=$(request GET "_cat/indices/${patterns}?h=index&expand_wildcards=all&ignore_unavailable=true" "${body}")
    if [ "${code}" != "200" ]; then
        echo "ERROR: could not list the indices (HTTP ${code})" >&2
        rm -f "${body}"
        exit 1
    fi
    left=$(tr -d ' ' < "${body}")
    code=$(request GET "_data_stream?filter_path=data_streams.name" "${body}")
    if [ "${code}" != "200" ]; then
        echo "ERROR: could not list the data streams (HTTP ${code})" >&2
        rm -f "${body}"
        exit 1
    fi
    left+=$'\n'$(grep -o '"name":"[^"]*"' "${body}" | cut -d'"' -f4 | grep -vx "${AUDIT_DATA_STREAM}" || true)
    rm -f "${body}"
    left=$(sed '/^$/d' <<< "${left}")
    if [ -n "${left}" ]; then
        echo "ERROR: the build left these in the indexer:" >&2
        echo "${left}" >&2
        exit 1
    fi
}

if [ "${1:-}" != "--no-wait" ]; then
    wait_for_content_sync
fi
echo "Deleting the indices created at build time"
delete_build_indices
check_build_indices
echo "Indices created at build time deleted"
