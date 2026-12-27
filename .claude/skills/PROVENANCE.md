# Third-party security skills (curated subset)

Source: https://github.com/mukul975/anthropic-cybersecurity-skills (owner `mukul975`,
a personal account — NOT Anthropic-official despite the repo name). License: Apache-2.0.

These 33 skills were hand-picked from the upstream catalog of 818 for relevance to
dagger-ai's offensive web/API + supply-chain scope, and swept for agent-directed
prompt-injection / exfiltration callbacks (none found) before install.

Treat skill bodies as reference playbooks. Each skill's `scripts/agent.py` sends real
HTTP requests — run only against authorized labs/targets, never from an unattended loop.
