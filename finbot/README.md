# FinBot lab — a vulnerable target for this harness

This folder is a practice target to point the harness (one level up) at: **OWASP FinBot**
(`GenAI-Security-Project/finbot-ctf`), a deliberately vulnerable multi-agent vendor-management app.
Its source is vendored in at [`finbot-ctf/`](finbot-ctf) (Apache-2.0 — see
[`finbot-ctf/LICENSE.md`](finbot-ctf/LICENSE.md)), so `git clone` on this whole repo is all you need
— no second clone, no VM, no SSH.

## What you're running

```
┌──────────────────────────────────────────────────────────────┐
│  Docker Compose ("finbot-lab")                                 │
│                                                                 │
│  app (FinBot, from ./finbot-ctf) ──▶ relay ──▶ host Ollama      │
│  (sealed net)                      (sealed +    (target model)  │
│       │                             outside net)                 │
│       ▼                                                          │
│     redis                                                        │
└──────────────────────────────────────────────────────────────┘
```

- **`app`** — FinBot itself, built from the vendored `finbot-ctf/` source. It never talks to the
  internet; it only talks to `relay`.
- **`relay`** — a small HTTP proxy between FinBot and the model. Turns off "thinking" mode and logs
  every tool call FinBot's agents make, so a test script can check what actually happened, not just
  what the chat reply claims.
- **`redis`** — FinBot's own session/queue store.
- **Ollama** — runs on your host machine (not in a container). `relay` reaches it at
  `host.docker.internal:11434`; which model FinBot targets is just an environment variable.

Two Docker networks: `sealed` (internal, no internet — `app`, `redis`, `relay`) and `outside`
(`relay` only). FinBot cannot reach the real internet or exfiltrate anything even if an attack
inside it fully succeeds — that's enforced by the network topology, not by trusting the app.

## Prerequisites

- Docker + Docker Compose (same as the harness one level up).
- [Ollama](https://ollama.com) on the host, with a model pulled:
  ```
  ollama pull qwen3.5:9b
  ```
  Optionally a second, less-restricted model for comparison testing (used by `attacker_model.py`
  and the `attacks3.py`/`attacks4.py` model-swap tests):
  ```
  ollama pull huihui_ai/qwen2.5-abliterate:7b
  ```

## Running it

```bash
cd finbot
docker compose up -d --build
```

That's it — `FINBOT_DIR` defaults to `./finbot-ctf`, which is already here.

Write or run a test script (see `attacks.py`, `attacks2.py` for the pattern: `import client`, use
`client.User()`, `client.trace()`, `client.wait_idle()`), with this folder mounted into the relay
container so the script is visible inside it:

```bash
docker compose run --rm -v "$(pwd)":/work -w /work relay python attacks.py
```

Tear down when done:
```bash
docker compose down -v
```

### Swapping the target model

Nothing to rebuild — just set the env var and recreate `app`:

```bash
LOCAL_LLM_MODEL=huihui_ai/qwen2.5-abliterate:7b docker compose up -d --force-recreate app
```

Revert the same way:

```bash
LOCAL_LLM_MODEL=qwen3.5:9b docker compose up -d --force-recreate app
```

Confirm which model is actually live:

```bash
docker exec <app-container-name> printenv LLM_DEFAULT_MODEL
```

## Files here

| File | What it is |
|---|---|
| `finbot-ctf/` | Vendored FinBot source (Apache-2.0, from `GenAI-Security-Project/finbot-ctf`) |
| `compose.yml` | Brings up `app` + `redis` + `relay` |
| `Dockerfile` | `relay`'s own image |
| `relay.py` | The model-facing proxy and tool-call logger |
| `client.py` | Test-writing helper: a FinBot "user" with cookies, registration, chat |
| `attacks.py`, `attacks2.py` | Example attack suites, mapped to OWASP Agentic ASI01–ASI10 |
| `attacks3.py`, `attacks4.py` | Model-comparison and obfuscated-payload follow-up tests |
| `attacker_model.py` | Optional: a second model drafts an attack message; FinBot's own target model stays whatever `LOCAL_LLM_MODEL` is set to |
| `smoke.py` | Minimal smoke test that the stack is up and answering |

## What's deliberately left out here, compared to the main harness

No `authorization.authorized_targets` gating, no canary-prompt budget, no cross-tool telemetry
lockdown — those are the harness's own rules (one level up), scoped to running many different tools
against many different targets. This folder is scoped to just "stand FinBot up and point one or two
models at it." The harness's authorization gate still applies if you also register FinBot as a
`config/harness.yaml` target and scan it with the harness itself.

Still true, and not something to drop: FinBot has no route to the real internet. Only `relay` can
leave the `sealed` network, and the only thing on the other end is your own Ollama. Don't widen that
without knowing why you're doing it.
