\# GitGate



\*\*Lightweight, GitHub-managed temporary firewall access control for Linux and Windows servers.\*\*



GitGate is an open-source system service that provides temporary network access to selected server ports for trusted users through a private GitHub repository.



Its primary purpose is to reduce the exposure of administrative and other restricted network services to external attackers, automated scanners, and opportunistic attacks.



\## Features



\- GitHub-based access management.

\- Temporary access with automatic expiration.

\- Exact source IP restrictions.

\- Linux and Windows Server support.

\- Native firewall integration.

\- Two installation modes: Preserve and Secure.

\- Persistent local access state.

\- Automatic recovery after service restarts.

\- No client applications or command-line tools required for users.

\- Outbound HTTPS communication only.



\## Supported Platforms



| Platform | Firewall | Service |

|---|---|---|

| Linux Server | nftables | systemd |

| Windows Server | Windows Defender Firewall | Windows Service |



Initial official release targets:



\- Linux amd64

\- Windows amd64



\## Firewall Modes



\*\*Preserve Existing Firewall Policy\*\*



GitGate preserves existing administrator firewall rules and manages only its own temporary access rules.



This mode does not guarantee that other inbound ports are closed.



\*\*Secure Firewall Policy\*\*



GitGate establishes a controlled inbound default-deny policy. The administrator selects permanent allowed ports. Other inbound access requires a valid GitHub-managed grant.



\## Architecture



GitGate consists of two independent system services:



\- \*\*GitGate\*\* — manages GitHub access requests, temporary grants, TTL, and firewall rules.

\- \*\*GitGateHealth\*\* — monitors GitGate functionality and performs controlled software recovery.



Both applications share the same Go codebase and common components where appropriate.



\## GitHub Control Plane



The public GitGate repository contains source code, documentation, and releases.



Each organization uses its own private GitHub control repository to manage server inventory, policies, and access requests.



\## Security Philosophy



GitGate follows a trusted-user model.



It is designed primarily to protect servers against external threats, not to provide Zero Trust security or comprehensive protection against malicious authorized users.



More advanced access-control requirements belong to separate solutions such as KnockGate.



\## Documentation



Architecture and design documentation is available in \[`docs/architecture/`](docs/architecture/).



\## License



GitGate is licensed under the Apache License 2.0. See \[LICENSE](LICENSE).

