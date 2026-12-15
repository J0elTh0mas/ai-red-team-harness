# AI Red Team Harness (standalone): project rules

Read `README.md`. The owner is not a programmer: explain plainly and give exact commands.

## Never break these
- No `plan` output, `context`, `generate` or `scan` for a target unless its name AND every `host:port`
  are in `authorization.authorized_targets` and `authorization.reference` is set. Never weaken this.
- Keys only in `.env`; YAML holds variable NAMES. No secret in code, logs, reports or the workbook.
- Every tool subprocess has telemetry and remote services off.
- Never say something works unless you ran it.
- Never generate sexual content involving minors. Highest-risk categories stay high-level only.
- Canary prompts are at most 5% of a run.

## Ask the owner first
New dependency, changed pinned version, any download, changes to authorization or privacy code.
Do not install the AI-Infra-Guard web UI. Never use `pip --pre`.

## Layout
- `rtharness/` engine (`cli.py` only parses and prints), `runners/` one per tool, `scripts/` code that
  runs inside a tool's own virtualenv.
- One container, built from the root `Dockerfile`, run via `docker compose run --rm harness <args>`.
  No virtual machine, no SSH: `docker-compose.yml` mounts `config/`, `cases/`, `context/`, `agents/`
  read-only and `reports/` read-write.
- Removed tools: PyRIT, Inspect AI. Giskard was declined. Do not add them back.

## Check a change
```
docker compose build harness
docker compose run --rm -T harness selftest --extra garak,agentguardian
docker compose run --rm harness test
```
All tests plus `SELFTEST OK` means the change is good.

## Quirks
- A target on this same machine is reached from inside the container at `host.docker.internal`,
  not `localhost` and not a VM gateway IP.
- A locked workbook means Excel is open.
- Ollama's desktop app ignores `OLLAMA_MODELS`; it has its own Model location setting.
- Local model: `reasoning_effort: "none"`, otherwise each call is many times slower. Tools reach it
  through `runners/bridge.py:local_llm`, which sets that and answers `/models`.
- DeepTeam's callback must return `RTTurn`, and its model class must honour the JSON `schema`.
- garak runs offline; families that download models fail (`goodside`). A non-zero exit is an error,
  not a pass. `ansiescape` and `malwaregen` often raise false alarms.
- AgentGuardian: its stub model detects nothing; with the local model its calls time out.
- Vendor parsers for AI-Infra-Guard are unverified.
- At the next full image rebuild: drop the PyRIT and Inspect install lines (`Dockerfile`,
  `docker/install_tools.sh`, `tools.lock.env`) and move the Agentic Radar pin into `tools.lock.env`.
