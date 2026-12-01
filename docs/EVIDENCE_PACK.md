# KubeGuard Preflight: Evidence Pack

This document records the work across the eight project lifecycle stages and links the screenshots currently present in `docs/evidence/`.

## Lifecycle record

| Stage | Name | Work and artifacts |
|---|---|---|
| 1 | Understand | Defined the engineering problem, target users, audit rules KG001–KG006, and input edge cases in [PROBLEM.md](PROBLEM.md). |
| 2 | Plan | Set repository conventions in [AGENTS.md](../AGENTS.md) and mapped the components in [architecture.svg](architecture.svg). |
| 3 | Build | Implemented the pure YAML/Dockerfile parser, audit rules, log triage, CLI, FastAPI adapter, and dashboard. |
| 4 | Test | Added parser, rules, log triage, CLI, and FastAPI TestClient coverage. Ran `pytest -v`; the latest recorded suite has 49 passing tests. |
| 5 | Review | Reviewed the core branch against `main` and the project guidance; fixed document-boundary, secret-detection/redaction, and triage-priority gaps, then reran the suite. See the review screenshot below. |
| 6 | Document | Added the project overview, architecture, installation and usage guidance in [README.md](../README.md), and this lifecycle record. |
| 7 | Ship | Added a pinned Python slim image, non-root runtime, health check, and Render Blueprint in [Dockerfile](../Dockerfile) and [render.yaml](../render.yaml). Live service: [kubeguard-preflight.onrender.com](https://kubeguard-preflight.onrender.com). Screenshot: [07-live-deploy.png.jpg](evidence/07-live-deploy.png.jpg). |
| 8 | Automate | Added push/PR CI, a weekly JSON-reporting audit workflow, sample manifest/config files, and the pre-PR audit skill. |

## Codex model and reasoning-effort metadata

The runtime identity available in this conversation identifies the agent as **Codex based on GPT-6**. The retained conversation and tool output do not expose per-stage model routing records or reasoning-effort settings. To avoid inventing metadata, the table records the available model identity and marks the effort level as unavailable for every stage; it does not claim those were independently logged for each historical turn.

| Stage | Model information available | Reasoning-effort level |
|---|---|---|
| 1 — Understand | Codex based on GPT-6 (session identity) | Not exposed in retained session metadata |
| 2 — Plan | Codex based on GPT-6 (session identity) | Not exposed in retained session metadata |
| 3 — Build | Codex based on GPT-6 (session identity) | Not exposed in retained session metadata |
| 4 — Test | Codex based on GPT-6 (session identity) | Not exposed in retained session metadata |
| 5 — Review | Codex based on GPT-6 (session identity) | Not exposed in retained session metadata |
| 6 — Document | Codex based on GPT-6 (session identity) | Not exposed in retained session metadata |
| 7 — Ship | Codex based on GPT-6 (session identity) | Not exposed in retained session metadata |
| 8 — Automate | Codex based on GPT-6 (session identity) | Not exposed in retained session metadata |

## Screenshots

All image files currently present in `docs/evidence/` are linked here:

1. [Stage 1 — Understand](evidence/01-understand.png.jpg)
2. [Stage 5 — Review PR](evidence/04-review-pr1.png.jpg)
3. [Web UI and CLI](evidence/05-web-ui-and-cli.png.jpg)
4. [Stage 6 — Document, Ship, and Automate](evidence/06-document-ship-automate.png.jpg)
5. [Stage 7 — Live deployment](evidence/07-live-deploy.png.jpg)

### Stage 1 — Understand

![Understand stage screenshot](evidence/01-understand.png.jpg)

### Stage 5 — Review

![Review stage screenshot](evidence/04-review-pr1.png.jpg)

### Web UI and CLI

![Web UI and CLI screenshot](evidence/05-web-ui-and-cli.png.jpg)

### Stage 7 — Live deployment

Live URL: [https://kubeguard-preflight.onrender.com](https://kubeguard-preflight.onrender.com)

![Live deployment screenshot](evidence/07-live-deploy.png.jpg)
