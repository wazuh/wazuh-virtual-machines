#!/bin/bash
# Removes every credential, certificate and CA the image build generated, so that no two instances
# deployed from a published AMI or OVA share any of them.
#
# The Wazuh 5.0 packages resolve their own credentials in their postinst (`resolve-credentials
# --install`): each mints its own CA in /etc/<package>/ca/, issues its pairs, publishes what its
# peers need in /etc/<package>/export/ and imports its peers'.
# Each package ships `resolve-credentials --clear` for exactly this case: it removes what that
# package made, so the next `--install` -- the first boot of the deployed instance -- starts from
# nothing.
#
# Must run as root with every Wazuh service stopped: each `--clear` refuses to run while its
# component is up.
#
# Exits non-zero, naming what is left, if anything built into the image survives.
#
# WORKAROUND (until the manager's --clear covers it; remove it then, the verification below keeps
# checking the result): remove the Server API JWT signing keypair.
#
# It also removes the start status of the manager's engine. It is not a credential, but it is
# build-time state too, and this script already runs in both images with every service stopped.

set -euo pipefail

INDEXER_RESOLVER="/usr/share/wazuh-indexer/bin/resolve-credentials.sh"
MANAGER_RESOLVER="/var/wazuh-manager/bin/wazuh-manager-resolve-credentials"
MANAGER_HOME="/var/wazuh-manager"
DASHBOARD_RESOLVER="/usr/share/wazuh-dashboard/bin/resolve-credentials"

INDEXER_CONF="/etc/wazuh-indexer"
MANAGER_CONF="/etc/wazuh-manager"
DASHBOARD_CONF="/etc/wazuh-dashboard"
# Security plugin configuration directories, in order of preference. The indexer built from the
# wazuh-indexer-security fork reads its configuration from wazuh-indexer-security/ and ignores
# opensearch-security/, which is only the directory of packages built before the fork.
INDEXER_SECURITY_CONF_DIRS=("${INDEXER_CONF}/wazuh-indexer-security" "${INDEXER_CONF}/opensearch-security")
INDEXER_MARKER="/var/lib/wazuh-indexer/.initialized"
MANAGER_RBAC_DB="${MANAGER_HOME}/api/configuration/security/rbac.db"
MANAGER_KEYSTORE_DIR="${MANAGER_HOME}/queue/keystore"
MANAGER_API_JWT_PRIVATE="${MANAGER_HOME}/api/configuration/security/private_key.pem"
MANAGER_API_JWT_PUBLIC="${MANAGER_HOME}/api/configuration/security/public_key.pem"
MANAGER_ENGINE_START_STATUS="${MANAGER_HOME}/data/store/engine/status/0"
INDEXER_KEYTOOL="/usr/share/wazuh-indexer/jdk/bin/keytool"
INDEXER_JDK_CA_ALIAS="wazuh-root-ca"
INDEXER_JDK_CACERTS_PASS="changeit"

jdk_ca_present() {
    "${INDEXER_KEYTOOL}" -list -cacerts -storepass "${INDEXER_JDK_CACERTS_PASS}" \
        -alias "${INDEXER_JDK_CA_ALIAS}" > /dev/null 2>&1
}

echo "Clearing the credentials resolved at build time"
# stdin from /dev/null: nothing run here may read input meant for this script. The indexer's
# --clear also puts the ${WAZUH_INDEXER_*_PASSWORD} placeholders back in internal_users.yml and
# takes its CA out of the JDK truststore; the manager's also empties rbac.db and its keystore.
"${INDEXER_RESOLVER}" --clear < /dev/null
"${MANAGER_RESOLVER}" --clear -H "${MANAGER_HOME}" < /dev/null
"${DASHBOARD_RESOLVER}" --clear < /dev/null

# WORKAROUND -- remove once the manager's --clear removes it itself.
#
# The JWT signing keypair is created the first time the API issues or checks a token, and --clear
# leaves it in place, so every instance would sign its tokens with the same key. The API creates a
# new keypair when neither file exists (they go together: it refuses to start with only one).
echo "Removing the Server API JWT signing keypair created at build time"
rm -f "${MANAGER_API_JWT_PRIVATE}" "${MANAGER_API_JWT_PUBLIC}"

# The engine takes a start as its first one only if this document does not exist. Left in the image,
# the first boot logs the expected "No active routes available" line at WARNING instead of INFO.
# Only this document: the rest of data/store holds the schemas the package installs, and the engine
# does not start without them.
echo "Removing the engine start status created at build time"
rm -f "${MANAGER_ENGINE_START_STATUS}"

echo "Verifying that nothing resolved at build time is left"
leftovers=()
# Each package keeps its files in its own directory; /etc/wazuh belongs to the 4.x layout.
[ -e /etc/wazuh ] && leftovers+=("/etc/wazuh")
[ -e "${INDEXER_MARKER}" ] && leftovers+=("${INDEXER_MARKER}")
[ -e "${MANAGER_RBAC_DB}" ] && leftovers+=("${MANAGER_RBAC_DB}")
[ -e "${MANAGER_ENGINE_START_STATUS}" ] && leftovers+=("${MANAGER_ENGINE_START_STATUS}")
for dir in "${MANAGER_KEYSTORE_DIR}" \
           "${INDEXER_CONF}/ca" "${INDEXER_CONF}/export" \
           "${MANAGER_CONF}/ca" "${MANAGER_CONF}/export" \
           "${DASHBOARD_CONF}/ca" "${DASHBOARD_CONF}/export"; do
    if [ -d "${dir}" ] && [ -n "$(find "${dir}" -mindepth 1 -print -quit)" ]; then
        leftovers+=("${dir} (not empty)")
    fi
done
indexer_internal_users=""
for dir in "${INDEXER_SECURITY_CONF_DIRS[@]}"; do
    if [ -f "${dir}/internal_users.yml" ]; then
        indexer_internal_users="${dir}/internal_users.yml"
        break
    fi
done
if [ -z "${indexer_internal_users}" ]; then
    leftovers+=("internal_users.yml (not found in ${INDEXER_SECURITY_CONF_DIRS[*]})")
else
    for key in WAZUH_INDEXER_ADMIN_PASSWORD WAZUH_INDEXER_KIBANASERVER_PASSWORD WAZUH_INDEXER_MANAGER_PASSWORD; do
        grep -q "\${${key}}" "${indexer_internal_users}" || leftovers+=("${indexer_internal_users} (no \${${key}} placeholder)")
    done
fi
# The manager's indexer-ca.pem is the indexer's CA, imported from the indexer's export/.
# indexer-connector*.pem is the client pair an older indexer package published for the manager: it
# stays in the list so an image built from such a package still fails if the pair survives the purge.
for cert in "${INDEXER_CONF}"/certs/* "${DASHBOARD_CONF}"/certs/* \
            "${MANAGER_CONF}"/certs/remoted*.pem "${MANAGER_CONF}"/certs/apid*.pem \
            "${MANAGER_CONF}"/certs/root-ca.pem "${MANAGER_CONF}"/certs/indexer-ca.pem \
            "${MANAGER_CONF}"/certs/indexer-connector*.pem \
            "${MANAGER_API_JWT_PRIVATE}" "${MANAGER_API_JWT_PUBLIC}"; do
    [ -e "${cert}" ] && leftovers+=("${cert}")
done
jdk_ca_present && leftovers+=("indexer JDK truststore (cacerts, alias ${INDEXER_JDK_CA_ALIAS})")

if [ "${#leftovers[@]}" -gt 0 ]; then
    echo "ERROR: the image still holds material resolved at build time:" >&2
    printf '  %s\n' "${leftovers[@]}" >&2
    exit 1
fi

echo "Build-time credentials, certificates and CA removed"
