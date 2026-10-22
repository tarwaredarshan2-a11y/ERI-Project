# Specialist agents

This directory groups the four original specialist-agent projects used by ERI. Each project remains self-contained; ERI calls it through the thin adapters in the repository-level `integrations/` package.

| Directory | Role | Notes |
| --- | --- | --- |
| `email-security-agent/` | Email Security Agent | Existing email analysis project and standalone interface. |
| `file-security-agent/` | File Security Agent | Existing file analysis project and standalone interface. |
| `log-security-agent/` | Log Security Agent | Existing log analysis project and standalone interface. |
| `network-security-agent/` | Network Security Agent | Existing network analysis project and standalone interface. |

Agent-specific requirements remain in their respective folders. Do not place ERI orchestration or UI code here.

Local virtual environments were preserved where present, but may need to be recreated after relocation; virtual environments are generally not portable between paths.
