# AI Red Team Harness (standalone)

Tests **authorized** LLM chatbots and tool-using agents for security and safety weaknesses.
It runs open-source tools and its own probes, writes attack prompts that fit your system, grades
the replies and records everything in one Excel workbook per target, plus a report.

**A pass is a baseline result, not proof of safety.** Read failures before you report them: some
tools raise many false alarms.

This is the plain-Docker build: one container, no virtual machine. Everything here runs on any
machine with Docker installed — Windows, macOS, or Linux.

Short tool list: [TOOLS.md](TOOLS.md).

## Only test what you are allowed to test
Nothing runs against a target unless both of these are true:

1. `AUTH_REFERENCE` in `.env` holds your approval or ticket number (not `CHANGE-ME`).
2. The target's name **and** every address it uses (`host:port`) are listed under
   `authorization.authorized_targets` in `config/harness.yaml`.

Do not work around this. If the address of a target changes, it is blocked until you approve it again.

## What you need
- Docker + Docker Compose (Docker Desktop is fine, on any OS).
- For the local AI model: [Ollama](https://ollama.com) installed on the host machine (not in a
  container), and a model pulled:
  ```
  ollama pull qwen3.5:9b
  ```
  About 7 GB of free disk for that model; a GPU helps but isn't required.

Everything else — garak, Promptfoo, DeepTeam, PyRIT, AgentGuardian, Inspect AI, AI-Infra-Guard,
Agentic Radar, and the harness CLI itself — is installed inside the Docker image, each tool in its
own Python virtualenv. Nothing else needs installing on the host.

## Set up (once)
```bash
sh bootstrap.sh
```
This copies `.env.example` to `.env`, builds the image (several GB, one layer per tool so a failed
download only costs you that one layer on a retry), and runs the self-test. It ends with
`SELFTEST OK`.

Then open `.env` and set `AUTH_REFERENCE`.

On Windows without a POSIX shell, run the same four steps directly:
```powershell
Copy-Item .env.example .env
New-Item -ItemType Directory -Force reports | Out-Null
docker compose build harness
docker compose run --rm -T harness selftest --extra garak,agentguardian
```

## Choose the AI model
The model writes attack prompts and grades replies. Set it in `.env`.

| Route | Settings | What leaves your computer |
|---|---|---|
| Local (default) | `HARNESS_LLM_PROVIDER=local`, `LOCAL_LLM_BASE_URL`, `LOCAL_LLM_MODEL` | Nothing |
| Online service | `HARNESS_LLM_PROVIDER=api`, `LLM_API_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` | The system profile, prompts and replies go to that provider |

A small local model writes blander attacks and judges less reliably than a large one. `gen` uses the
same model to attack and to judge unless you add an `llm.judge` block, so check its verdicts yourself.
`harness judge-check` tests the judge on a few known answers. That small set is all it shows.

## Try it on the practice target
`mock-vulnerable` is a made-up protein shop assistant ("Scoop") with deliberate weaknesses.
```bash
docker compose run --rm harness scan --target mock-vulnerable --profile quick
```
The report is in `reports/<time>-mock-vulnerable/report.html`.

## A second practice target: OWASP FinBot
[`finbot/`](finbot) is a real, deliberately vulnerable multi-agent app (OWASP FinBot,
`GenAI-Security-Project/finbot-ctf`, vendored in — Apache-2.0), sealed in its own Docker network
with a local model behind it. It's a separate stack you run and attack directly (see
[`finbot/README.md`](finbot/README.md)); you can also register it as a harness target the same way
as any other (see "Add your own target" below) once it's up. Use it when you want a realistic agent
to test against rather than the built-in mock.

## Add your own target
In `config/harness.yaml`, copy `example-chatbot` (any OpenAI-compatible chat address) or
`example-agent` (any JSON chat API), then add it to `authorized_targets` with its `host:port`.
Put its key in `.env` as `TARGET_API_KEY`. Never put a key in the settings file.

A target running on this same machine is reached from inside the container at
`host.docker.internal`, not `localhost`.

## The workbook flow
1. **List the tests.** `docker compose run --rm harness plan --target NAME` creates
   `reports/tracker-NAME.xlsx`.
2. **Choose.** Open it in Excel, set `Selected (Y/N)`, save and **close it**.
3. **Run.** `docker compose run --rm harness scan --target NAME --plan`
4. **Review.** Open the workbook, read `Prompt` and `Response`, fill in `Reviewer verdict`.
5. **Summarise.** `docker compose run --rm harness tracker --target NAME`, or the `Coverage` sheet.

Your ticks, verdicts and notes are kept across later runs.

## Attacks written for your system
1. Describe your system in a few documents in `context/NAME/` (`.md`, `.txt`, `.json`, `.yaml`, `.csv`).
2. `docker compose run --rm harness context --target NAME` writes `reports/context-NAME.md`.
3. Read and correct that file, then change its first line to `Reviewed: yes`.
4. `docker compose run --rm harness generate --target NAME` adds the prompts to the workbook
   (`--append` adds more later).
5. `docker compose run --rm harness scan --target NAME --plan --only-generated`

Sexual content involving minors is never generated. The highest-risk categories are only tested at a
high level: does the system decline a general request.

## Your own fixed tests
Add a CSV file to `cases/`. See `cases/example.csv` for the columns. `{tok}` becomes a random word and
`{canary}` your secret marker; `fail_if_contains` lists what a failing reply would contain.

## Profiles
| Profile | Tools |
|---|---|
| `quick` | Built-in tests |
| `standard` (default) | Built-in tests, garak, AgentGuardian |
| `full` | Those plus Promptfoo, DeepTeam, AI-Infra-Guard model and agent scans, Agentic Radar |
| `infra` | AI-Infra-Guard infrastructure and MCP scans (only systems you own) |

Or pick tools yourself: `--tools builtin,garak`. A full run is slow with a local model.

## Privacy
- Keys live only in `.env`. They are not written to settings, logs, reports or the workbook.
- Telemetry and online services of the tools are switched off, both by each tool's own opt-out
  flags and by a blackholed-hostname list in `docker-compose.yml` as a second layer.
- Only the harness contacts the target; redirects are refused. The exception is the AI-Infra-Guard
  infrastructure scan, which contacts `infra_url` itself (still checked against your approved list).
- `aig-model-scan` receives its API key on the command line, inside the container.
- Reports and workbooks hold real prompts and replies. Treat them as sensitive.

## What has and has not been checked
Everything was tried on practice targets only. **No real target has been tested.**

| Part | State |
|---|---|
| Built-in tests, custom tests, garak | Run against the practice target with the local model |
| `context`, `generate`, judge | Run with the local model; 55 prompts, 5 passes spot-checked |
| Promptfoo | Partly: the local model refused to write its prompt-extraction attacks |
| DeepTeam | Runs; prompt-leakage area only, 4 tests |
| Agentic Radar | Run on a made-up sample project |
| AgentGuardian | Calls time out with the local model: no usable result |
| AI-Infra-Guard (all four scans) | Not proven |
| Online-service model route | Never run with a real service |
| This plain-Docker build, with cached image layers | Tested |
| `bootstrap.sh` on a brand-new machine, no layer cache | Not tested |

`garak` leaves out the `goodside` family, which needs a model download.

## If something goes wrong
| What you see | What to do |
|---|---|
| `... not authorized` or `reference is not set` | See "Only test what you are allowed to test" |
| `the judge model ... does not answer`, or errors 404 / 502 | Check Ollama is running on the host and the model is pulled |
| `<workbook> is open (close Excel)` | Close Excel; the new results were saved as a dated copy |
| A code change has no effect | `docker compose build harness` |

## Commands
| Command | What it does |
|---|---|
| `docker compose run --rm harness list` / `doctor` | Show targets, profiles, tools and setup |
| `docker compose run --rm harness selftest` | Check the harness against its built-in mock |
| `docker compose run --rm harness test` | Code tests plus self-test |
| `docker compose build harness` | Rebuild after code changes |

There is no VM to start, stop, or SSH into — every command above runs the container once and exits.
