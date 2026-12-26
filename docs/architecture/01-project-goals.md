\# GitGate — Project Goals



\## 1. Overview



GitGate is a lightweight, open-source server firewall access management system for Linux and Windows servers.



It provides temporary network access to selected server ports for trusted users through a private GitHub control repository.



GitGate helps reduce the exposure of administrative and other restricted network services to external attackers, automated scanners, and opportunistic attacks.



The public GitGate repository contains source code, documentation, and releases. Each organization uses its own private control repository for operational configuration and access requests.



\## 2. Primary Goal



The primary goal of GitGate is to provide controlled, temporary network access to selected server ports for trusted users while reducing unnecessary exposure to the public Internet.



Depending on the selected firewall installation mode, GitGate either manages its own temporary access rules while preserving existing administrator firewall rules, or enforces a controlled inbound default-deny policy.



Access requests are managed through GitHub. GitGate periodically retrieves the repository configuration, processes new requests, and applies the corresponding firewall rules.



Access automatically expires after the requested duration.



\## 3. Supported Platforms



GitGate is designed to support:



\- Linux Server — using nftables and systemd.

\- Windows Server — using Windows Defender Firewall and Windows Services.



Both platforms share the same core application logic, configuration format, access model, and GitHub integration.



Platform-specific firewall and service management are implemented separately.



Initial official release targets are Linux amd64 and Windows amd64.



\## 4. Operating Model



GitGate follows these principles:



\- GitHub is the single control plane for access configuration and requests.

\- Each organization uses a private GitHub control repository to manage its servers and access requests.

\- Users manage access requests through GitHub, without installing client applications or command-line tools.

\- GitGate operates exclusively as a background system service.

\- Only outbound HTTPS connections to GitHub are required.

\- No inbound management ports, webhooks, or GitHub Actions are required.

\- Access is granted for a user-defined duration, subject to configured maximum limits.

\- Expired access is automatically removed from GitGate's effective firewall configuration.

\- Existing established connections are not intentionally terminated when access expires, where the operating system permits this; new connections are denied.



GitGate supports two firewall installation modes:



\### 4.1 Preserve Existing Firewall Policy



In this mode:



\- Existing administrator firewall rules remain unchanged.

\- GitGate adds and removes only its own temporary access rules.

\- GitGate does not guarantee that all other inbound ports are closed.



This mode is intended for administrators who want temporary access management without migrating their existing firewall policy.



\### 4.2 Secure Firewall Policy



In this mode:



\- GitGate establishes a controlled inbound default-deny policy.

\- The administrator selects permanent inbound ports that must remain accessible.

\- Conflicting inbound allow rules are identified and disabled as part of a controlled installation migration.

\- The original configuration is preserved for conflict-aware restoration.

\- Other inbound access is allowed only through valid GitHub-managed grants with exact source IP restrictions.



Secure mode must not be reported as successfully installed unless its effective firewall policy has been verified.



If the existing firewall configuration cannot be safely managed, installation must fail rather than leave an ambiguous security state.



\## 5. Security Philosophy



GitGate is designed around a trusted-user model.



Users authorized to submit access requests through the private GitHub control repository are considered trusted.



The primary security objective is protection against external threats, not continuous verification or monitoring of authorized users.



GitGate is not a Zero Trust solution.



It does not attempt to provide comprehensive protection against malicious actions by authorized users.



GitGate is intentionally designed to remain simple and predictable. More advanced access-control and Zero Trust requirements belong to separate solutions, such as KnockGate.



\## 6. Explicit Non-Goals



The following capabilities are intentionally outside the scope of GitGate:



\- Zero Trust architecture.

\- Continuous identity verification.

\- Individual user session revocation.

\- Complex identification of multiple users behind the same public IP address.

\- Protection against malicious actions by authorized users.

\- Client-side access management applications.

\- Command-line access request tools for end users.

\- Support for GitLab, Gitea, Bitbucket, or other repository providers.

\- Incoming management connections to the server.

\- Custom kernel drivers or firewall drivers.



More advanced access-control requirements belong to separate solutions, such as KnockGate.



\## 7. Design Priorities



GitGate development prioritizes:



1\. Simplicity and reliability.

2\. Minimal attack surface.

3\. Predictable access expiration.

4\. Minimal dependencies.

5\. Consistent behavior across Linux and Windows.

6\. Safe and automatic integration with supported firewall configurations.

7\. Easy installation, operation, and maintenance.



\## 8. Project Scope



GitGate is intended to be a small, dependable system service that performs one clearly defined task:



\*\*Temporarily grant network access to trusted users while reducing the exposure of protected server ports to external threats.\*\*



In Secure mode, non-permanent inbound access is restricted to valid GitHub-managed grants.



In Preserve mode, existing administrator firewall policy is retained while GitGate manages its own temporary access rules.

