# GitGate

**Good old direct Internet access is back.** No VPN tunnel, no proxy hop, no tunnel MTU surprises. Just direct connections to your server — with the firewall opening only the access that has been explicitly granted, for only as long as it is needed.

GitGate is a lightweight, Git-driven temporary firewall access manager for Linux and Windows servers. It is designed for self-hosted services, personal infrastructure, homelabs, small teams and organizations that want to stop leaving management and application ports permanently exposed to the public Internet.

GitGate does not route, proxy or tunnel user traffic. It reads access requests from a private Git repository and updates the server firewall. Once access is granted, the client connects directly to the server's public address.

> **Scope:** GitGate is a practical exposure-reduction tool for trusted users and relatively small environments. It is not a complete Zero Trust Network Access (ZTNA) platform. If you need identity-aware, per-request Zero Trust access and a broader security architecture, take a look at **KnockGate**.

## Why GitGate?

### Direct connections, without a VPN stack

Traditional remote-access setups often introduce another network layer: VPN clients, gateways, tunnel routing, proxy configuration, DNS changes, split tunneling and MTU troubleshooting.

For many self-hosted services, that infrastructure is unnecessary. The user simply needs temporary permission to connect to one service on one server.

GitGate keeps the data path straightforward:

- No VPN client is required.
- No proxy or traffic relay is involved.
- No tunnel encapsulation or tunnel MTU issues are introduced by GitGate.
- No inbound GitGate management API or web dashboard is exposed.
- The user connects directly to the server using the normal application or client.

GitGate only controls whether the firewall permits the connection. It does not carry the traffic.

### Open listening ports are an unnecessary invitation

A service listening on a public interface can be discovered by Internet-wide scanning. The fact that a service requires authentication does not make its listening port invisible.

The threat environment keeps changing:

- **Continuous automated scanning:** public IPv4 space is routinely scanned for reachable services and common ports.
- **Fast vulnerability discovery:** newly disclosed vulnerabilities, including zero-days, can be investigated and operationalized quickly. AI-assisted tooling can lower the effort needed to analyze software, identify weak configurations and automate parts of reconnaissance. This does not mean every vulnerability is automatically exploitable, but it makes unnecessary exposure harder to justify.
- **Automated exploitation attempts:** once a service or vulnerable version is identified, opportunistic attacks can be launched at scale.
- **Log noise:** unsolicited connection attempts, protocol probes, authentication failures and exploit payloads create noise that makes useful events harder to spot.
- **Resource consumption:** connection attempts and application-level probes can consume CPU, memory, network capacity and log storage. The impact varies by service and attack volume, but a service that does not need to be public should not have to process Internet traffic in the first place.
- **More exposed software means more risk:** every publicly reachable service adds another component, protocol implementation and configuration that must be kept secure and patched.

Authentication, patching, rate limits and application hardening remain important. But they are not reasons to expose a port to everyone when only a few known source addresses need access.

**The simplest request to handle is the connection that never reaches the service.**

### Small tools deserve sensible protection — not necessarily a giant security platform

Not every self-hosted application needs a VPN cluster, identity provider, reverse-proxy mesh or enterprise ZTNA deployment.

A homelab, a few VPS instances, a private Git service, a database or a small operations team often needs something simpler:

1. Keep the service inaccessible from unwanted source addresses.
2. Allow a trusted source IP when access is needed.
3. Limit the permission to specific TCP/UDP ports.
4. Remove the permission automatically after a short period.
5. Manage the request through a Git repository with a reviewable history.

That is the problem GitGate is built to solve.

GitGate uses a trusted-user model. It does not replace strong authentication, endpoint security, patching, network segmentation or a full Zero Trust architecture. It provides a focused and understandable layer of network exposure control.

### Git-based control plane

- Access requests are ordinary YAML files.
- Changes can be reviewed through normal Git workflows.
- The control repository can be private and hosted on GitHub, GitLab, Gitea, Forgejo or Bitbucket Cloud.
- Servers make outbound HTTPS requests to read their configuration.
- Accepted grants are recorded locally and survive service restarts.
- Permissions expire according to their original expiration time.

## What can GitGate protect?

GitGate works at the network layer. It does not need to understand the application protocol behind a port. If a service uses TCP or UDP, its listening port can be controlled by the host firewall.

Examples include:

| Category | Examples |
|---|---|
| Remote administration | SSH (22), RDP (3389), WinRM (5985/5986), VNC (5900) |
| Server panels | Proxmox (8006), Cockpit (9090), Portainer (9443), Webmin (10000) |
| Databases | PostgreSQL (5432), MySQL/MariaDB (3306), Redis (6379), MongoDB (27017) |
| DevOps and monitoring | Kubernetes API (6443), Grafana (3000), Prometheus (9090), Zabbix |
| Self-hosted services | Private Git servers, registries, CI/CD systems, dashboards and custom applications |
| VPN/proxy endpoints | WireGuard (51820/udp), OpenVPN (1194/udp or configured TCP), SOCKS and HTTP proxies |

These are examples, not ports opened automatically by GitGate. Always use the actual port and protocol configured by the application.

## How it works

1. An administrator creates a private **control repository**.
2. Each GitGate server is registered in `inventory.yaml` with a stable UUID.
3. A trusted user or administrator adds an access event under `access/`.
4. GitGate polls the configured branch (default: every 30 seconds) over outbound HTTPS.
5. GitGate validates the event, resolves its target server(s), and records an accepted grant in the local append-only state ledger.
6. GitGate creates the corresponding firewall permission.
7. At the original expiration time, GitGate removes the firewall permission automatically.

The control repository distributes new requests and inventory changes. The local ledger remains authoritative for grants already accepted by a server. Removing an accepted event from Git does not revoke that grant; see [Revoking access](#revoke-access).

## Firewall modes

GitGate supports two modes. Choose deliberately during installation.

### Preserve Mode

**Use Preserve Mode when you already manage your firewall and want GitGate to add temporary permissions without replacing your existing policy.**

- Existing administrator firewall rules remain in place.
- GitGate adds and removes only GitGate-owned temporary permissions.
- Existing inbound services remain governed by the firewall rules already configured by the administrator.
- Preserve Mode does **not** close unrelated listening ports and does **not** make an otherwise exposed server private.

Preserve Mode is the conservative choice when introducing GitGate to a server with an established firewall configuration.

**Status:** implemented on Linux and Windows.

### Secure Mode

**Use Secure Mode when the goal is to make the server appear closed to unsolicited inbound connections.**

- Applies a default-deny inbound policy on the supported platform.
- Starts with an empty permanent inbound TCP/UDP allow-list.
- Allows only explicitly configured permanent TCP/UDP ports and valid temporary GitGate grants.
- Removes temporary permissions when grants expire or are revoked.
- Explicit TCP/UDP allowances do not automatically allow ICMP or ICMPv6.
- Outbound connections are retained.
- Local/internal interfaces are handled according to the platform's Secure Mode interface policy.

Secure Mode changes the effective inbound firewall policy. Before enabling it, identify every service that must remain reachable. If you administer a remote server over SSH or RDP, include the actual management port in the permanent allow-list or ensure you have another recovery path.

Every permanently allowed inbound port makes the server more visible and increases its attack surface. Only allow ports that must be reachable from the public Internet. For example, a public website may require TCP 80 and 443; SSH, RDP, databases and administration panels usually should not be permanently exposed.

**Status:** implemented on Linux and Windows. Windows Secure Mode audits existing inbound firewall rules before activation and requires explicit approval to disable conflicting local rules.

### Mode comparison

| Behavior | Preserve | Secure |
|---|---|---|
| Keeps existing administrator firewall policy | Yes | No; inbound policy is controlled by GitGate |
| Closes unrelated inbound ports | No | Yes, according to supported platform policy |
| Temporary GitGate grants | Yes | Yes |
| Permanent inbound port allow-list | Not used to replace existing policy | Explicitly configured; empty by default |
| Recommended for | Existing firewall setups | Servers intended to deny unsolicited inbound traffic |

## Supported platforms and repository providers

### Operating systems

| Platform | Preserve Mode | Secure Mode | Automated installer |
|---|---:|---:|---:|
| Linux | Implemented | Implemented | Implemented; installs systemd services |
| Windows Server / Windows | Implemented | Implemented | Implemented; installs Windows services |

The supplied Ansible deployment targets **Linux with systemd only**. Windows installation uses the native `gitgate install` command and Windows Service Control Manager.

### Repository providers

| Provider | Status |
|---|---|
| GitHub | Implemented |
| GitLab, including Self-Managed | Implemented |
| Gitea | Implemented |
| Forgejo | Implemented |
| Bitbucket Cloud | Implemented |
| Bitbucket Data Center | Not supported |

For GitHub, automated installation accepts `owner/repository`. Other supported providers use an absolute HTTP or HTTPS repository URL.

## Download

The first public pre-release is **GitGate 1.0.0 Beta 1**.

[GitHub Releases](https://github.com/anderssupertec/GitGate/releases/tag/v1.0.0-beta.1)

Direct downloads:

- [Linux amd64](https://github.com/anderssupertec/GitGate/releases/download/v1.0.0-beta.1/gitgate-linux-amd64)
- [Windows amd64](https://github.com/anderssupertec/GitGate/releases/download/v1.0.0-beta.1/gitgate-windows-amd64.exe)
- [SHA256SUMS.txt](https://github.com/anderssupertec/GitGate/releases/download/v1.0.0-beta.1/SHA256SUMS.txt)

Verify a downloaded binary against the published checksums before installation.

The pre-release currently provides Linux amd64 and Windows amd64 binaries. Other architectures can be built from source.

## Installation overview

GitGate supports automated installation on both Linux and Windows. The installer:

1. Validates the repository provider and control repository.
2. Validates two separate credentials: a temporary bootstrap token with repository write access and a runtime token with repository read access only.
3. Registers the server in the control repository.
4. Stores the runtime credential using the platform-specific protected storage.
5. Writes the platform-specific configuration.
6. Prepares the selected firewall mode.
7. Installs and starts the main service and independent health-monitor service.

The firewall mode must be explicit for automated installation: `preserve` or `secure`. Secrets are read from protected files and are never accepted as command-line values.

## 1. Create the control repository

Create a private repository in your Git provider, for example:

`my-org/gitgate-control`

Use `main` as the branch unless you choose another branch and pass it during installation.

The first automated installation bootstraps the repository. It creates or updates the server registration in `inventory.yaml` and creates `access/initial.yaml` if needed.

Typical layout:

```text
gitgate-control/
├── inventory.yaml
└── access/
    ├── initial.yaml
    ├── alice.yaml
    └── operations.yaml
```

### `inventory.yaml`

The installer creates the first server entry and its UUID. Do not invent or reuse a UUID. Use the exact server ID printed by the installer.

Example:

```yaml
servers:
  ubuntu-edge-01:
    id: "UUID-PRINTED-BY-INSTALLER"
    status: active
    tags:
      - production
      - edge

  windows-edge-01:
    id: "UUID-PRINTED-BY-INSTALLER"
    status: active
    tags:
      - production
      - windows
```

- The map key is the server name used by access events.
- `id` is a stable UUIDv4. Do not change it after registration.
- `status` is `active` or `disabled`.
- `tags` are optional labels for selecting groups of servers.

A disabled server does not receive new grants. Existing grants for that server are revoked when the server processes the updated inventory.

### `access/initial.yaml`

The bootstrap process creates:

```yaml
events: []
```

Only YAML files directly inside `access/` are read. Put event files directly in that directory, not in nested folders.

## 2. Create repository tokens

GitGate uses two separate credentials. They must be different.

- **Bootstrap token:** temporary repository read/write credential used only by the installer to create or update the initial server registration and control-repository files.
- **Runtime token:** read-only repository credential used by the running GitGate service to read inventory and access events.

Never use the bootstrap token as the runtime token. Never put either token in Git, a YAML configuration file, a command-line argument, a script committed to the repository or a log.

### GitHub fine-grained personal access tokens

For GitHub, create **Fine-grained personal access tokens**, not classic PATs:

<https://github.com/settings/personal-access-tokens/new>

GitHub documentation: [Managing your personal access tokens](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens).

For each token:

1. Sign in with an account that can access the private control repository.
2. Open **Settings → Developer settings → Personal access tokens → Fine-grained tokens**.
3. Click **Generate new token**.
4. Choose the resource owner (the user or organization that owns the control repository).
5. Under **Repository access**, select **Only select repositories** and choose only the GitGate control repository.
6. Configure the permissions below.
7. Generate the token and copy it immediately. GitHub only displays the token value at creation time.

#### Bootstrap token (temporary)

Suggested name: `GitGate bootstrap - gitgate-control`

| Setting | Value |
|---|---|
| Resource owner | Control repository owner |
| Repository access | Only select repositories |
| Selected repository | Only `gitgate-control` |
| Contents | **Read and write** |
| Metadata | Read-only (GitHub-required/default) |
| All other permissions | No access |

The write permission is required for the initial repository bootstrap. This token is not saved as the runtime credential. Revoke it in GitHub after successful installation.

#### Runtime token (service credential)

Suggested name: `GitGate runtime - gitgate-control`

| Setting | Value |
|---|---|
| Resource owner | Control repository owner |
| Repository access | Only select repositories |
| Selected repository | Only `gitgate-control` |
| Contents | **Read-only** |
| Metadata | Read-only (GitHub-required/default) |
| All other permissions | No access |

The running service only needs to read the control repository. Keep this token read-only and rotate it before expiration.

If the repository belongs to an organization, the organization may require approval of fine-grained tokens. A pending token may not be able to access the repository until approved.

### Other Git providers

For GitLab, Gitea, Forgejo and Bitbucket Cloud, create provider-specific tokens with the minimum repository scopes that permit:

- bootstrap: read repository contents and create/update repository files;
- runtime: read repository contents only.

Permission names differ by provider and hosting version. Do not blindly apply GitHub permission names to another provider. Restrict both credentials to the control repository wherever the provider supports repository-level scoping.

## 3. Linux installation

These steps are for an administrator installing GitGate on a supported Linux system using systemd.

### 3.1 Obtain the executable

Download the Linux amd64 binary from the [GitGate 1.0.0 Beta 1 release](https://github.com/anderssupertec/GitGate/releases/tag/v1.0.0-beta.1), or build from source:

```bash
git clone https://github.com/anderssupertec/GitGate.git
cd GitGate
go build -o gitgate ./cmd/gitgate
```

Install it:

```bash
sudo install -o root -g root -m 0755 ./gitgate /usr/local/bin/gitgate
```

Check the CLI:

```bash
gitgate --help
gitgate install --help
```

### 3.2 Create protected token files

Use root-owned files with mode `0600`. The following commands prompt without echoing the token values:

```bash
sudo install -d -o root -g root -m 0700 /root/.gitgate-secrets

sudo bash -c 'umask 077; read -rsp "Bootstrap token: " t; echo; printf "%s" "$t" > /root/.gitgate-secrets/bootstrap; unset t'

sudo bash -c 'umask 077; read -rsp "Runtime token: " t; echo; printf "%s" "$t" > /root/.gitgate-secrets/runtime; unset t'

sudo chmod 0600 /root/.gitgate-secrets/bootstrap /root/.gitgate-secrets/runtime
```

Do not type token values directly in shell commands: command lines may be stored in shell history or exposed through process listings.

### 3.3 Install in Preserve Mode

```bash
sudo gitgate install \
  --provider github \
  --repository my-org/gitgate-control \
  --branch main \
  --server-name ubuntu-edge-01 \
  --firewall-mode preserve \
  --bootstrap-token-file /root/.gitgate-secrets/bootstrap \
  --runtime-token-file /root/.gitgate-secrets/runtime
```

For GitLab, Gitea, Forgejo or Bitbucket Cloud, use the provider name and the full repository URL:

```bash
sudo gitgate install \
  --provider gitlab \
  --repository https://gitlab.example.com/ops/gitgate-control \
  --branch main \
  --server-name ubuntu-edge-01 \
  --firewall-mode preserve \
  --bootstrap-token-file /root/.gitgate-secrets/bootstrap \
  --runtime-token-file /root/.gitgate-secrets/runtime
```

### 3.4 Install in Secure Mode

Secure Mode applies a default-deny inbound policy. **Review management access before running this command.** If you are connected over SSH, include the actual SSH port in the permanent allow-list or have console/out-of-band recovery access.

Example: keep SSH and a public HTTPS website reachable:

```bash
sudo gitgate install \
  --provider github \
  --repository my-org/gitgate-control \
  --branch main \
  --server-name ubuntu-edge-01 \
  --firewall-mode secure \
  --permanent-allowed-ports 22/tcp,80/tcp,443/tcp \
  --bootstrap-token-file /root/.gitgate-secrets/bootstrap \
  --runtime-token-file /root/.gitgate-secrets/runtime
```

If no permanent inbound ports are needed, omit `--permanent-allowed-ports`. The permanent allow-list is empty by default.

Do not add a port merely because it is commonly used. Each permanent inbound port increases public visibility and attack surface. Explicit TCP/UDP ports do not open ICMP or ICMPv6.

### 3.5 Verify and clean up

The Linux installer prepares the firewall, writes the configuration and runtime credential, installs the executable and installs/enables/starts `gitgate.service` and `gitgate-health.service`.

Check the services:

```bash
sudo systemctl status gitgate.service
sudo systemctl status gitgate-health.service
sudo journalctl -u gitgate.service -n 100 --no-pager
sudo journalctl -u gitgate-health.service -n 100 --no-pager
```

After successful installation, remove the temporary token files:

```bash
sudo rm -f /root/.gitgate-secrets/bootstrap /root/.gitgate-secrets/runtime
sudo rmdir /root/.gitgate-secrets
```

Then revoke the bootstrap token in the Git provider. The runtime token remains necessary for repository polling.

### 3.6 Recover an interrupted installation

If configuration and runtime credentials were saved but deployment failed, fix the reported cause and run:

```bash
sudo gitgate install --resume
```

`--resume` uses the existing configuration and runtime credential. It does not repeat repository bootstrap or overwrite the existing configuration.

## 4. Windows installation

Windows installation requires an elevated PowerShell session (**Run as Administrator**) and a Windows amd64 executable.

### 4.1 Obtain the executable

Download `gitgate-windows-amd64.exe` from the [GitGate 1.0.0 Beta 1 release](https://github.com/anderssupertec/GitGate/releases/tag/v1.0.0-beta.1).

For example, save it to:

```text
C:\Install\GitGate\gitgate.exe
```

Check the CLI:

```powershell
C:\Install\GitGate\gitgate.exe --help
C:\Install\GitGate\gitgate.exe install --help
```

### 4.2 Create protected token files

Use two different tokens: a temporary bootstrap token with repository read/write access and a runtime token with repository read-only access.

The following PowerShell example creates a directory whose ACL grants access only to SYSTEM and local Administrators, then writes the two tokens to files without displaying their values:

```powershell
$secretDir = 'C:\ProgramData\GitGate-InstallSecrets'
New-Item -ItemType Directory -Force -Path $secretDir | Out-Null

icacls $secretDir /inheritance:r
icacls $secretDir /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'

function Save-GitGateSecretFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$Prompt
    )

    $secure = Read-Host -Prompt $Prompt -AsSecureString
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)

    try {
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
        [System.IO.File]::WriteAllText($Path, $plain, [System.Text.UTF8Encoding]::new($false))
        $plain = $null
    }
    finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
        $secure.Dispose()
    }
}

Save-GitGateSecretFile `
    -Path (Join-Path $secretDir 'bootstrap.txt') `
    -Prompt 'GitGate bootstrap token'

Save-GitGateSecretFile `
    -Path (Join-Path $secretDir 'runtime.txt') `
    -Prompt 'GitGate runtime token'
```

The files contain plaintext tokens temporarily. Keep the directory ACL restricted, do not copy the files into the repository, and remove the files after successful installation.

### 4.3 Install in Preserve Mode

```powershell
C:\Install\GitGate\gitgate.exe install `
    --provider github `
    --repository my-org/gitgate-control `
    --branch main `
    --server-name windows-edge-01 `
    --firewall-mode preserve `
    --bootstrap-token-file 'C:\ProgramData\GitGate-InstallSecrets\bootstrap.txt' `
    --runtime-token-file 'C:\ProgramData\GitGate-InstallSecrets\runtime.txt'
```

### 4.4 Install in Secure Mode

Secure Mode changes the effective inbound Windows Firewall policy. Review all services that must remain reachable before installation.

For example, to keep HTTPS reachable:

```powershell
C:\Install\GitGate\gitgate.exe install `
    --provider github `
    --repository my-org/gitgate-control `
    --branch main `
    --server-name windows-edge-01 `
    --firewall-mode secure `
    --permanent-allowed-ports 443/tcp `
    --bootstrap-token-file 'C:\ProgramData\GitGate-InstallSecrets\bootstrap.txt' `
    --runtime-token-file 'C:\ProgramData\GitGate-InstallSecrets\runtime.txt'
```

If the server must accept inbound RDP, include its actual port (normally `3389/tcp`) or ensure console/out-of-band recovery access. Do not assume that a management port should be permanently exposed to the Internet.

#### Windows Firewall conflict approval

Before enabling Secure Mode, GitGate audits active inbound Allow rules. Conflicting local rules must be explicitly approved for disabling.

For an interactive installation, GitGate displays the conflicts and asks for confirmation.

For unattended installation, pass the explicit approval flag:

```powershell
--disable-conflicting-firewall-rules
```

Example:

```powershell
C:\Install\GitGate\gitgate.exe install `
    --provider github `
    --repository my-org/gitgate-control `
    --branch main `
    --server-name windows-edge-01 `
    --firewall-mode secure `
    --permanent-allowed-ports 443/tcp `
    --disable-conflicting-firewall-rules `
    --bootstrap-token-file 'C:\ProgramData\GitGate-InstallSecrets\bootstrap.txt' `
    --runtime-token-file 'C:\ProgramData\GitGate-InstallSecrets\runtime.txt'
```

GitGate saves the original identities and profiles of the rules it disables to:

```text
C:\ProgramData\GitGate\data\firewall-conflicts.json
```

The backup is used to preserve the original rule state for restoration. Rules managed by Group Policy or other conditions that prevent GitGate from guaranteeing the requested policy cause Secure Mode activation to fail rather than silently claiming success. Interface classification uses Windows network profiles and routing information; unusual static routes or external reachability on a Private/Domain-profile interface may not match the normal classification assumptions. Review the host's network profiles and routes and test the policy in a recoverable environment before relying on Secure Mode.

Every permanently allowed inbound port increases public visibility and attack surface. The default permanent allow-list is empty. Explicit TCP/UDP allowances do not automatically allow ICMP or ICMPv6.

### 4.5 What the Windows installer configures

The automated Windows installer:

- bootstraps the control repository and registers the server;
- validates runtime repository read access;
- encrypts the runtime credential with machine-scope Windows DPAPI;
- writes the configuration under ProgramData;
- prepares the selected Windows Firewall mode;
- installs `gitgate.exe` under Program Files;
- creates or updates two automatic-start Windows services;
- runs both services as `LocalSystem`;
- starts both services.

Services:

| Service name | Purpose |
|---|---|
| `GitGate` | Repository polling, access-event processing and firewall management |
| `GitGateHealth` | Independent health monitoring of the main service |

After installation, remove the temporary token files and revoke the bootstrap token:

```powershell
Remove-Item 'C:\ProgramData\GitGate-InstallSecrets\bootstrap.txt' -Force
Remove-Item 'C:\ProgramData\GitGate-InstallSecrets\runtime.txt' -Force
Remove-Item 'C:\ProgramData\GitGate-InstallSecrets' -Force
```

The runtime token is stored encrypted by GitGate. The bootstrap token is not saved.

### 4.6 Recover an interrupted Windows installation

If the installer reports that configuration and runtime credentials were saved but firewall preparation or service deployment failed, resolve the reported issue and retry from an elevated PowerShell session:

```powershell
& 'C:\Program Files\GitGate\gitgate.exe' install --resume
```

If Secure Mode requires explicit approval of conflicting rules during recovery, pass the approval flag:

```powershell
& 'C:\Program Files\GitGate\gitgate.exe' install --resume --disable-conflicting-firewall-rules
```

The resume operation uses the existing configuration and runtime credential. It does not repeat repository bootstrap.

### 4.7 Windows runtime paths

| Purpose | Path |
|---|---|
| Executable | `C:\Program Files\GitGate\gitgate.exe` |
| Configuration | `C:\ProgramData\GitGate\gitgate.yaml` |
| Runtime credentials | `C:\ProgramData\GitGate\credentials\<provider>.dpapi` |
| State and firewall backup data | `C:\ProgramData\GitGate\data\` |
| Firewall conflict backup | `C:\ProgramData\GitGate\data\firewall-conflicts.json` |

The runtime credential is encrypted with machine-scope DPAPI so the LocalSystem service can read it. Protect ProgramData using normal Windows ACLs; do not make runtime data or credentials readable by ordinary users.

## 5. Ansible deployment (Linux only)

The repository includes an Ansible playbook in [`deploy/ansible/`](deploy/ansible/). It uses the same Linux installer; it does not implement a second installation mechanism.

The playbook:

- copies a previously built Linux executable to a temporary location;
- writes bootstrap and runtime credentials to root-only temporary files;
- invokes `gitgate install` with explicit `preserve` or `secure` mode;
- removes temporary secret files;
- checks that both systemd services are active.

Use Ansible Vault for tokens. Do not put plaintext tokens in `group_vars`, inventory, playbook source or Git history.

### 5.1 Build the Linux binary

On a trusted build machine:

```bash
mkdir -p deploy/ansible/files
go build -o deploy/ansible/files/gitgate-linux-amd64 ./cmd/gitgate
```

For ARM64 Linux:

```bash
GOOS=linux GOARCH=arm64 go build -o deploy/ansible/files/gitgate-linux-arm64 ./cmd/gitgate
```

Adjust the playbook's `gitgate_binary_local` path or output filename to match the binary you built.

### 5.2 Create encrypted Ansible variables

From the Ansible controller:

```bash
mkdir -p group_vars/gitgate files
ansible-vault create group_vars/gitgate/vault.yml
```

Enter:

```yaml
gitgate_bootstrap_token: "PASTE_BOOTSTRAP_TOKEN_HERE"
gitgate_runtime_token: "PASTE_RUNTIME_TOKEN_HERE"
```

The file is encrypted by Ansible Vault when saved. Ensure the plaintext values are not copied into another unencrypted file.

### 5.3 Inventory example

`inventory.ini`:

```ini
[gitgate]
ubuntu-edge-01 ansible_host=192.0.2.10 ansible_user=ubuntu
```

Start from [`deploy/ansible/inventory.ini.example`](deploy/ansible/inventory.ini.example).

Use your actual host, SSH user and authentication configuration. The Ansible user must be able to become root (`become: true`).

### 5.4 Configure the playbook

Preserve Mode example:

```yaml
gitgate_provider: github
gitgate_repository: my-org/gitgate-control
gitgate_branch: main
gitgate_server_name: ubuntu-edge-01
gitgate_firewall_mode: preserve
gitgate_permanent_allowed_ports: ""
```

Secure Mode example:

```yaml
gitgate_provider: github
gitgate_repository: my-org/gitgate-control
gitgate_branch: main
gitgate_server_name: ubuntu-edge-01
gitgate_firewall_mode: secure
gitgate_permanent_allowed_ports: "22/tcp,443/tcp"
```

For Secure Mode, include the actual management port if you administer the host remotely. Do not assume SSH uses port 22.

### 5.5 Run Ansible

```bash
ansible-playbook \
  -i inventory.ini \
  deploy/ansible/deploy-gitgate.yml \
  --ask-vault-pass \
  -e @deploy/ansible/vars.example.yml
```

The playbook targets Linux hosts using systemd. It is not a Windows deployment playbook. On a host with an existing GitGate configuration it calls `install --resume`; it does not repeat repository bootstrap or rotate the stored runtime credential.

## 6. Request temporary access

An access event is a YAML document containing an `events` list. Create a new file directly under `access/`, for example `access/alice.yaml`:

```yaml
events:
  - id: "alice-2026-12-29-001"
    targets:
      servers:
        - ubuntu-edge-01
      tags: []
    access:
      source_ip: "198.51.100.25"
      protocol: tcp
      ports:
        - 22
      duration: 30m
```

Replace the documentation IP with the real public source IP from which the user will connect. `198.51.100.25` is a documentation-only TEST-NET address.

Fields:

- `id`: unique event ID. Treat accepted events as immutable; use a new ID for each new request.
- `targets.servers`: exact inventory server names.
- `targets.tags`: optional inventory tags; all matching active servers may be selected.
- `access.source_ip`: one exact IPv4 or IPv6 address, not a CIDR.
- `access.protocol`: `tcp` or `udp`.
- `access.ports`: one or more destination ports.
- `access.duration`: positive duration using `m`, `h` or `d`.

Examples:

```yaml
# One server by name
targets:
  servers:
    - ubuntu-edge-01
  tags: []
```

```yaml
# All active servers with a tag
targets:
  servers: []
  tags:
    - production
```

```yaml
# Multiple ports in one event (same source IP and protocol)
access:
  source_ip: "198.51.100.25"
  protocol: tcp
  ports:
    - 22
    - 8443
  duration: 1h
```

Supported duration examples: `15m`, `2h`, `1d`. The local maximum TTL defaults to `24h`; an event cannot exceed the server's configured maximum.

Commit and push the event to the branch configured on the server. GitGate will process it on the next polling cycle (default 30 seconds).

### Revoke access

Deleting or editing an event in Git does **not** revoke an already accepted grant. The local ledger is authoritative.

To revoke all grants associated with a server, set its inventory status to `disabled`:

```yaml
servers:
  ubuntu-edge-01:
    id: "KEEP-THE-EXISTING-UUID"
    status: disabled
    tags:
      - production
```

When that server processes the inventory update, it removes its active GitGate permissions and marks the grants revoked. Re-enabling the server does not restore those grants. A new event with a new ID is required.

A separate per-event immediate revocation command is not currently exposed.

## 7. Verify and troubleshoot

### Linux services

```bash
sudo systemctl is-active gitgate.service
sudo systemctl is-active gitgate-health.service
sudo journalctl -u gitgate.service -n 100 --no-pager
sudo journalctl -u gitgate-health.service -n 100 --no-pager
```

### Windows services

Run in elevated PowerShell:

```powershell
Get-Service -Name GitGate, GitGateHealth
Get-WinEvent -LogName Application -MaxEvents 100 |
    Where-Object { $_.ProviderName -match 'GitGate' }
```

### Local state

Linux default state path:

```bash
sudo tail -n 30 /var/lib/gitgate/state.jsonl
```

Windows default state path:

```powershell
Get-Content 'C:\ProgramData\GitGate\data\state.jsonl' -Tail 30
```

Typical states include `accepted`, `active`, `expired`, `firewall_error`, `revocation_pending` and `revoked`.

### Linux firewall

For nftables and iptables-nft:

```bash
sudo nft -a list ruleset
sudo nft list table inet gitgate
```

For iptables:

```bash
sudo iptables-save
sudo ip6tables-save
```

With the `iptables-nft` backend, GitGate rules may be visible in the `inet gitgate` nftables table rather than as ordinary iptables rules.

### Windows Firewall

Run in elevated PowerShell:

```powershell
Get-NetFirewallProfile |
    Format-Table Name, Enabled, DefaultInboundAction, DefaultOutboundAction

Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound |
    Format-Table DisplayName, Enabled, Action, Profile
```

### Common issues

| Symptom | Check |
|---|---|
| Git provider returns 401/403 | Token expiration, repository selection, resource owner, organization approval and permissions |
| Bootstrap validation fails | Bootstrap token needs repository write access |
| Runtime validation fails | Runtime token needs repository read access |
| Server does not receive an event | Correct branch, YAML extension, file directly under `access/`, exact server name/tag and valid YAML |
| Grant active but rule not visible in `iptables-save` | Inspect `nft list ruleset` and the configured backend |
| Event removed but rule remains | Expected for an accepted grant; disable the server to revoke all grants |
| Secure Mode cuts off SSH/RDP | Use console recovery; configure the correct management port before activating Secure Mode |
| Windows Secure Mode reports conflicting rules | Review the displayed rules; approve disabling only if appropriate, or remove the conflicts yourself and retry |
| Windows Secure Mode refuses activation | Check Group Policy and active inbound rules; GitGate fails closed when it cannot guarantee the requested policy |
| Deployment failed after config was written | Resolve the error and run `gitgate install --resume` |

## Runtime paths

### Linux

| Purpose | Path |
|---|---|
| Executable | `/usr/local/bin/gitgate` |
| Configuration | `/etc/gitgate/gitgate.yaml` |
| Runtime token (GitHub) | `/etc/gitgate/github.token` |
| Runtime token (other providers) | `/etc/gitgate/<provider>.token` |
| State ledger | `/var/lib/gitgate/state.jsonl` |
| Heartbeat | `/var/lib/gitgate/state.jsonl.heartbeat` |
| Main systemd unit | `/etc/systemd/system/gitgate.service` |
| Health systemd unit | `/etc/systemd/system/gitgate-health.service` |

### Windows

| Purpose | Path |
|---|---|
| Executable | `C:\Program Files\GitGate\gitgate.exe` |
| Configuration | `C:\ProgramData\GitGate\gitgate.yaml` |
| Runtime credential | `C:\ProgramData\GitGate\credentials\<provider>.dpapi` |
| State ledger | `C:\ProgramData\GitGate\data\state.jsonl` |
| Firewall conflict backup | `C:\ProgramData\GitGate\data\firewall-conflicts.json` |

## CLI reference

```text
gitgate --help
gitgate install --help
```

Main commands:

| Command | Purpose |
|---|---|
| `gitgate install` | Interactive Linux installation preparation |
| `gitgate install [options]` | Automated Linux or Windows installation |
| `gitgate install --resume` | Resume an interrupted Linux or Windows deployment |
| `gitgate service --config PATH` | Run the main service |
| `gitgate health-service --config PATH` | Run the independent health watchdog |

Automated installation options:

| Option | Purpose |
|---|---|
| `--provider` | `github`, `gitlab`, `gitea`, `forgejo`, `bitbucket` |
| `--repository` | GitHub `owner/repository`; absolute URL for other providers |
| `--branch` | Control repository branch; default `main` |
| `--server-name` | Inventory name; defaults to system hostname |
| `--firewall-mode` | Required: `preserve` or `secure` |
| `--permanent-allowed-ports` | Comma-separated ports such as `22/tcp,443/tcp` |
| `--bootstrap-token-file` | File containing temporary read/write token |
| `--runtime-token-file` | File containing runtime read-only token |
| `--config` | Linux: `/etc/gitgate/gitgate.yaml`; Windows: `C:\ProgramData\GitGate\gitgate.yaml` |
| `--disable-conflicting-firewall-rules` | Windows only; explicitly approve disabling conflicting local inbound Allow rules |
| `--resume` | Retry deployment using existing configuration and runtime credential |

Linux token files must not grant group or other access. On Windows, protect token files with Windows ACLs. Tokens are read from files and are never accepted as command-line values.

## Security model and limitations

- GitGate is a firewall access manager, not an application authentication system.
- Use strong authentication on the protected service even when GitGate controls its port.
- Use exact source IP addresses and short grant durations.
- Keep the runtime repository token read-only and repository-scoped.
- Revoke the bootstrap token after installation.
- Preserve Mode does not close unrelated ports.
- Secure Mode changes inbound firewall policy and must be planned carefully.
- The permanent inbound TCP/UDP allow-list is empty by default.
- Every permanent inbound port increases public visibility and attack surface.
- Explicit TCP/UDP allowances do not automatically allow ICMP or ICMPv6.
- GitGate does not protect a compromised client or server.
- GitGate does not inspect application payloads or replace endpoint security.
- The trust model assumes that control-repository administrators and users allowed to create access events are trusted.

## Build and test

The project declares Go 1.25.0 in `go.mod`.

```bash
go build ./...
go test -count=1 -timeout 30s ./...
go vet ./...
```

Build release binaries:

```powershell
# Windows amd64
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
go build -o gitgate-windows-amd64.exe ./cmd/gitgate

# Linux amd64
$env:GOOS = 'linux'
$env:GOARCH = 'amd64'
go build -o gitgate-linux-amd64 ./cmd/gitgate

Remove-Item Env:GOOS
Remove-Item Env:GOARCH
```

Or build natively on the target operating system.

## Architecture documentation

- [`docs/architecture/04-configuration.md`](docs/architecture/04-configuration.md)
- [`docs/architecture/05-event-model.md`](docs/architecture/05-event-model.md)
- [`docs/architecture/06-firewall-integration.md`](docs/architecture/06-firewall-integration.md)
- [`docs/architecture/07-access-lifecycle.md`](docs/architecture/07-access-lifecycle.md)
- [`docs/architecture/09-linux-platform.md`](docs/architecture/09-linux-platform.md)
- [`docs/architecture/10-windows-platform.md`](docs/architecture/10-windows-platform.md)

## License

See [LICENSE](LICENSE).
