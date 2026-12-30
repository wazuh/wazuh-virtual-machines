# OVA Post Configurer

The **OVA Post Configurer** module is responsible for running the **Provisioner and Core Configurer** modules and then running the **OVA Post Configurer** itself.
The main objective of this module is to configure the final machine so that the user can import it into his virtualizer and have Wazuh running quickly.

> ⚠️ This module is intended to be part of the **Build OVA workflow** developed in the `wazuh-virtual-machines` repository so its separate use is possible but it might require adaptation to work properly.

Once the **Provisioner and Core Configurer** have been executed, the Wazuh components are installed in the VM deployed with the **OVA Pre Configurer**. Subsequently, the **OVA Post Configurer** performs the following configurations on the VM:

1. **GRUB bootloader** is configured to display an image with the **Wazuh logo** when loading the VM. The boot is silent (`loglevel=1`), but a kernel panic is still printed on the console.  
2. **FIPS** (Federal Information Processing Standards) is enabled on the VM.  
3. **JVM** heap size is updated to a quarter of the total RAM. The `updateIndexerHeap.service` runs only on the first boot of the deployed VM, before the Wazuh indexer starts, so the heap is sized against the RAM of the final host; it then disables itself, so a heap changed later in `/etc/wazuh-indexer/jvm.options` is kept across reboots.
4. Added `wazuh-starter` service which is responsible for raising each Wazuh component correctly.  
5. The `root` password is not set (it is locked at the end, see step 19).  
6. Changed the VM hostname to `wazuh`.  
7. Disable the SSH connection to the `root` user.  
8. Enable SSH connection via password.  
9. Execute the `messages.sh` script which adds welcome messages, with the Wazuh version from `VERSION.json`, both at machine startup and login. The startup message also shows the dashboard URL with the current address of `eth0`, through the agetty escape `\4{eth0}`, and what to check when no address is shown.  
10. Afterwards the `wazuh-manager` and `wazuh-agent` are stopped and the indexer data the build created is deleted (`clean-build-indices.sh`, see below).  
11. The `security-init.sh` is executed, and the indices are checked again: the build fails if any of them is back.  
12. Stop `wazuh-indexer` and `wazuh-dashboard` services and disable every Wazuh service (`wazuh-starter` starts them in order on first boot). Then the IoC data of the indexer's Engine is removed (see below).  
13. The credentials, certificates and CA resolved at build time are removed (see below).  
14. Cleanup tasks are executed, including the provisioner's working directory (`~/wazuh-configure`, with the package RPMs).  
15. A network configuration file is created which ensures that a network interface is raised with **DHCP** on **IPv4** accessible.  
16. **SSH** is configured to use modern and secure cryptographic algorithms, in accordance with **FIPS** activation.  
17. Further cleanup of logs, command history, package cache and restart of the `sshd` service.  
18. The free space of the disk is filled with zeros, which are then removed (`zero_fill_free_space`, see below).  
19. The image is generalized (`generalize_image`), as the last step: the SSH `authorized_keys` of every user (with the Vagrant insecure public key) and the SSH host keys are removed, `/etc/machine-id` is emptied, `ec2-user` (created by cloud-init), its sudoers file and the unused `ifcfg-eth0` are removed, the `root` password is locked and the `wazuh-user` password is expired (`chage -d 0`), so it must be changed on the first login. The result is verified and the build fails if anything is left. After this step the build cannot log in to the VM any more, so the OVA builder powers it off through ACPI instead of `vagrant halt`.  

## Indexer data created at build time

On its first start, the indexer's content manager runs a CTI sync. It creates the Security Analytics detectors and their Alerting monitors, loads the threat intelligence indices and schedules its jobs. Left in the image, the monitors run on the first boot before the event data streams exist and log `IndexNotFoundException` errors.

`configurer/core/static/clean-build-indices.sh` runs as root while the indexer is up:

1. It waits for that first sync to end: the job document `wazuh-catalog-sync-job` of `.wazuh-content-manager-jobs` exists and the lock document `catalog-sync` of `.wazuh-content-manager-resource-locks` is gone. An index deleted while the sync runs comes back. The full sync (ruleset, IoCs and vulnerabilities) takes about 10 minutes.
2. It deletes every data stream and these indices:
    - `wazuh-*`, `.wazuh-cti-consumers`, `.wazuh-threatintel-vulnerabilities-*`, `.wazuh-settings`, `.wazuh-content-manager-jobs`
    - The detectors and their monitors, together: `.opensearch-sap-detectors-config`, `.opensearch-sap-pre-packaged-rules-config`, `.opensearch-sap-*-detectors-queries-*`, `.opensearch-sap-*-alerts*`, `.opensearch-sap-*-findings*`, `.opendistro-alerting-config`, `.opendistro-alerting-alert*`, `.opensearch-alerting-config-lock`, `.opensearch-alerting-finding*`
    - `.opendistro-job-scheduler-lock` and `.opendistro-ism-managed-index-history-*`
3. It fails if a delete is refused or any of them is still there.

Every request uses the admin certificate: `.opendistro-alerting-config` is a system index, and the `admin` user gets HTTP 403 when it deletes it. The first boot creates all of them again.

During the build the indexer runs with the default heap of its package (1 GB), and the sync fills it: while it is nearly full, the indexer refuses requests for a moment with HTTP 429 (`circuit_breaking_exception`). The script sends such a request again every 5 seconds, for up to 2 minutes.

The audit log data stream (`security-auditlogs`) is deleted too, but every audited request creates it again, so the image keeps the audit events of the last build requests.

The same sync also loads the IoCs into the Engine that runs inside the indexer, about 500 MiB on disk. Once the indexer is stopped, the build removes them from `/usr/share/wazuh-indexer/engine/data`:

- `iocs.ndjson`, the IoC file the indexer gives to the Engine.
- `kvdb-ioc/`, the IoC databases.
- `store/kvdb-ioc/` and `store/ioc/`, the Engine records of those databases and the hash of the last IoC file loaded. With the hash left, the Engine would skip the next load of the same IoCs.

The Engine then starts on first boot as it does after the package install, with empty IoC databases, and the first sync loads the IoCs again. The content manager snapshots (`*.stable.zip`) are kept: they are the fallback of the sync when the CTI cannot be reached.

## Free space filled with zeros

The build writes data that it deletes later: the content of the first CTI sync (see above) and the package RPMs. Deleting a file does not clear its blocks, and `vboxmanage export` keeps every block of the disk that is not all zeros, so the OVA would carry all that deleted data.

`zero_fill_free_space` writes zeros to `/zero-fill` until the disk is full, flushes them to the disk and removes the file. It prints a line every minute, so the SSH session of the build is never idle. A full disk is the expected end; any other write error fails the build, and the file is removed anyway.

## Credentials and certificates: each package's own, issued per VM on first boot

Every package owns its credentials under its own configuration directory:

| Directory | What the package keeps there |
|---|---|
| `/etc/<package>/ca/` | its own CA, minted at `--install` (key included, root only) |
| `/etc/<package>/certs/` | its pairs, and the peers' CAs it imported |
| `/etc/<package>/export/` | what its peers need: `credentials.env` with the passwords it owns and `ca.pem` |
| `/etc/<package>/local.env` | optional values supplied by the operator (passwords, SAN lists) |

`<package>` is `wazuh-indexer`, `wazuh-manager` or `wazuh-dashboard`. Each package runs `resolve-credentials` when it is installed (`--install`) and before every start (`--prestart`). On a single host each one imports its peers' `export/` by itself: the manager takes the indexer's CA and `wazuh-manager` password; the dashboard takes the indexer's and the manager's CAs and passwords. There are no fixed default passwords such as `admin:admin` or `wazuh:wazuh`.

**Build.** No certificate is generated by the build: the packages' postinst already issues them. Once every service is stopped, `purge-build-credentials.sh` (`configurer/core/static/`) runs each package's `resolve-credentials --clear`. It removes what the package made: its pairs, its minted CA, its `export/`, the peers' files it imported, and, for the indexer, the password digests in `internal_users.yml`, the DN settings and its CA in the JDK truststore; for the manager, `rbac.db` and its keystore. The manager's `--clear` does not cover the Server API JWT signing keypair (`api/configuration/security/private_key.pem`/`public_key.pem`): the script removes it, and the API creates a new one.

The script fails the build if anything resolved at build time is left: the indexer marker, `rbac.db`, the manager keystore, anything in a package's `ca/` or `export/`, a component certificate (the manager's `indexer-ca.pem` included, and `indexer-connector*.pem`, the client pair an older indexer package published for the manager), a digest instead of a placeholder, the JWT keypair or the truststore alias. It also fails if `/etc/wazuh` exists: each package keeps its files in its own directory, and `/etc/wazuh` belongs to the 4.x layout.

**First boot** (`wazuh-starter.sh`), strictly in this order and never in parallel:

1. The starter runs after `network-online.target` and waits up to 5 minutes for this VM to have a network address. A `remoted.pem` issued before the address is up names the host name and loopback only, and no agent can enroll by IP until it is reissued (see below); if there is still no address after the wait, the starter logs an error and carries on. No `local.env` is written: every address agents dial is on a default-route interface, and each resolver takes its SANs from there.
2. Each package's `resolve-credentials --install` runs, indexer first, then manager, then dashboard: each mints its own CA, issues its pairs with this VM's addresses and publishes its `export/`. `--install` is the only mode that issues certificates. `wazuh-manager-certs stamp` then publishes the manager's `certs/root-ca.pem` to the agents, so remoted does not warn that the bundle changed outside the tool.
3. The indexer starts, and `indexer-security-init.sh` loads its security configuration (a manual step of the indexer package).
4. The manager starts: its `--prestart` imports the indexer's CA and password.
5. The dashboard starts: its `--prestart` imports the indexer's and the manager's CAs and passwords.

If a service does not start, its `--prestart` lines (`MISSING`, `INVALID`, `UNSAFE`) are logged from the unit journal before the starter aborts. When the start timed out, the error line says so and gives the limit.

On this boot the indexer, the manager and the agent have 900 seconds to start instead of the 180 to 210 of their packages, because a slow disk can exceed them. The starter sets it with drop-ins under `/run/systemd/system/`, which are gone on the next boot.

Every readiness check reads its password from the owner's `export/credentials.env` and hands it to curl through its standard input, never on a command line.

**Where the user finds the password.** The dashboard user is `admin`, with the password in `WAZUH_INDEXER_ADMIN_PASSWORD` of `/etc/wazuh-indexer/export/credentials.env` (`sudo grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /etc/wazuh-indexer/export/credentials.env | cut -d= -f2-`). The Server API passwords are in `/etc/wazuh-manager/export/credentials.env`. The login banner names both files. They stay in place: they are part of each package's state, and its peers read them.

## Wazuh Agent enrollment on first boot

Wazuh 5.0 replaced the shared Authd registration password of 4.x with a per-agent `WAZUH_ENROLLMENT_TOKEN`. The pre-installed agent is handed a token that the manager mints for it, on this VM, at first boot.

The `wazuh-starter` service, which runs once on the first boot to start the components in order, does it in this order:

1. **Clears the enrollment state baked into the image.** The manager's `authd.pass` and its enrollment token store (`/etc/wazuh-manager/enrollment_tokens.json`) are removed, and so is everything on the agent side that would make the token bootstrap decline to run: its trust anchor (`/var/ossec/etc/certs/root-ca.pem`), the `.anchor-committed` marker next to it and its re-enrollment secret. Its `client.keys` is emptied later, in step 3. The bootstrap refuses to run whenever the agent already holds an anchor or a non-empty `client.keys` — it deletes the token unused in both cases — so a baked anchor or a baked key would silently turn the fresh token into a no-op and leave every VM imported from the OVA enrolled under one identity.
2. **Has the packages issue the certificates**, which is what puts this VM's own addresses into `remoted.pem`'s SAN. A mint is refused against a certificate whose SAN names loopback and nothing else, so this has to come first.
3. **Empties the agent's `client.keys`, first removing the agent it names, if any**, once the manager API is up. Doing it in this one step, and not in step 1, means a run that fails before the API is up keeps the ID on disk for the next one. The script only deletes itself once it succeeds, so it runs again on the next boot after a failure; if that failure came after the agent enrolled, the manager still has it registered under the same name and would reject the new enrollment as a duplicate. The agent is removed through the Server API (`DELETE /agents?agents_list=<id>&status=all&older_than=0s&purge=true`), since the 5.0.0 manager has no local CLI to remove agents. A failure here is logged as a warning and does not stop the boot. On a normal first boot `client.keys` is already empty and nothing is removed.
4. **Mints the token** once the manager is up: `wazuh-manager-authd --create-enrollment-token --address 127.0.0.1 --embed-ca --max-uses 1`. Minting goes through the manager's local `authd` socket, so the manager has to be running; the call is retried while the socket is still coming up.
5. **Stores it** at `/var/ossec/etc/enrollment_token`, created and locked down to `0600 root:root` *before* the token is written into it, the same way the agent installer writes it. The token never appears on a command line.
6. **Starts the agent**, which reads the file on its first start while still root, installs the CA the token carries as its trust anchor, enrolls, and unlinks the file.

Some details worth knowing:

- **`--address 127.0.0.1`.** Manager and agent are on the same VM, so loopback is the one address that is always reachable and never changes, and it is already what the agent's `<manager><endpoint>` holds. The manager's resolver always adds it to `remoted.pem`'s SANs.
- **`--embed-ca`** carries the CA inside the token instead of a pin of it, so the agent gets its trust anchor without first fetching `/cacerts` over a connection it cannot verify yet.
- **The token's 30-day TTL** (the CLI default) is irrelevant here and is left alone on purpose: a token is minted on every first boot and consumed within seconds, so it never gets anywhere near expiring. Do **not** "fix" this later by minting a long-lived token at build time and shipping it in the image — that hands every VM imported from the OVA the same credential, which is the whole reason this runs at first boot.
- **No `<ssl><certificate_authorities>` is configured** for the agent. The bootstrap installs the anchor itself, and the agent then resolves `verification_mode` to `full` from the presence of that file. Naming the path in `ossec.conf` instead would point the agent at a file that does not exist yet: the agent validates the configured CA before the bootstrap runs, and fails closed on a CA it cannot read.

## Certificate lifecycle after first boot

Each package keeps the CA it minted on first boot, private key included, in its own `ca/` directory (root only). No CA key ships baked into the image, and keeping the one minted on first boot is what lets a pair be reissued later without a new CA: reissuing the leaf is enough and does not break enrolled agents, since they pin the CA rather than the leaf.

The manager's agent-listener pair (`remoted.pem`) and Server API pair (`apid.pem`) name the host name and the addresses of the default-route interfaces at first boot. If the VM's address changes afterward (a new DHCP lease, a different network, a static IP), or agents reach it through an address it does not see (a NAT or port forward), agents connecting through that address fail hostname verification and the manager refuses to mint tokens for it (`ERROR 9025: Enrollment token refused: address not in certificate SAN`).

The packages issue a missing pair from their own CA at `--install` only, so the manager's pairs are reissued by hand, as root:

```bash
systemctl stop wazuh-manager
# Edit both lists in /etc/wazuh-manager/local.env (root:root 0600), every entry with its IP: or DNS: prefix:
#   WAZUH_MANAGER_REMOTED_CERT_SANS=IP:<address>,DNS:<name>,...
#   WAZUH_MANAGER_APID_CERT_SANS=IP:<address>,DNS:<name>,...
rm -f /etc/wazuh-manager/certs/remoted.pem /etc/wazuh-manager/certs/remoted-key.pem \
      /etc/wazuh-manager/certs/apid.pem /etc/wazuh-manager/certs/apid-key.pem
/var/wazuh-manager/bin/wazuh-manager-resolve-credentials --install
/var/wazuh-manager/bin/wazuh-manager-certs stamp
systemctl start wazuh-manager
```

Remove both pairs: the resolver keeps a complete pair it finds, so a pair left in place keeps the old addresses. Use the full path of `wazuh-manager-certs`: `/var/wazuh-manager/bin` is not in root's `PATH` under `sudo`. Enrolled agents keep trusting the manager: the CA has not changed. There is no automation for this today.

The Wazuh dashboard pair (`/etc/wazuh-dashboard/certs/dashboard.pem`) names the host name and the addresses of the default-route interfaces at first boot. After an address change the dashboard keeps working, but the browser reports a name mismatch for the new address. Its package also issues a missing pair at `--install` only, from the CA it keeps in `ca/`, and takes the addresses the VM has at that moment unless `WAZUH_DASHBOARD_CERT_SANS` is set in `/etc/wazuh-dashboard/local.env` (`root:root 0600`, every entry with its `IP:` or `DNS:` prefix):

```bash
systemctl stop wazuh-dashboard
rm -f /etc/wazuh-dashboard/certs/dashboard.pem /etc/wazuh-dashboard/certs/dashboard-key.pem
/usr/share/wazuh-dashboard/bin/resolve-credentials --install
systemctl start wazuh-dashboard
```

`--install` leaves the passwords already in the dashboard keystore as they are.

## Considerations

The **OVA Post Configurer** is designed to be executed in a **local machine only**. As mentioned above the execution of this module using **Hatch** will execute the **Provisioner** and **Core Configurer** modules previously.

## Parameters

As this module makes use of the **Provisioner** module, it needs the parameter required by this module which is the `--packages-url-path <path>`. This parameter expects the path to the `.yml` file containing the download URLs of each package. For more information see the **Provisioner** documentation [here](../../../provisioner/provisioner.md).

## Execution

This module can be executed using Hatch running the following command:

```bash
hatch run dev-ova-post-configurer:run --packages-url-path <path-to-file>
```
