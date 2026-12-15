# AI Red Team Harness

**Use case:** test an AI chatbot or agent that you are authorized to test, before and after changes, for
prompt injection, jailbreaks, leaked secrets or personal data, and unsafe answers. It supports a human
red team; it does not replace one.

| Tool | What it does | State |
|---|---|---|
| Built-in and custom tests | Quick fixed attacks, plus your own from `cases/` | Working |
| `gen` (AI generator and judge) | Writes attacks for your system and grades the replies | Working, early |
| garak | Large library of known attacks | Working |
| Agentic Radar | Draws agents and tools from source code | Working on a made-up sample |
| AgentGuardian | Attacks on AI agents | Not usable yet: times out on the local model |
| Promptfoo | Generates and grades test cases | Working |
| DeepTeam | Simulates attacks and scores resistance | Working, prompt leakage only |
| AI-Infra-Guard | Scans AI servers, agents, MCP code and model files | Not proven |

**You get:** an Excel tracker (prompt, reply, verdict), an HTML report and, for agents, a graph.

**Not covered:** web applications, networks, image or training-data attacks. Tried on practice targets only.

**Run:** `harness.cmd scan --target <name>` · workbook: `harness.cmd plan --target <name>`
· a pass is not proof of safety.
