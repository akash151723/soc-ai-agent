# SOC AI Agent

An AI-assisted security operations pipeline. It parses logs from multiple sources, detects and correlates attacks, scores their severity, and uses a local LLM agent to explain each incident and recommend a response, with human approval for dangerous actions.

## Architecture

```
Logs (SSH auth.log, nginx access.log)
  -> Parsers (common event schema)
  -> SQLite database
  -> Detection rules (brute force, SQL injection, web scanning)
  -> Correlation (account compromise, multi-stage attack)
  -> Severity scoring (explainable points)
  -> AI agent (local LLM via Ollama + playbooks)
  -> Human approval -> Response tools (simulated)
  -> HTML dashboard
```

## Features

- Two log sources parsed into one common schema
- Detection rules mapped to MITRE ATT&CK (T1110, T1190, T1595, T1078)
- Correlation: failed logins followed by a successful login; web recon and SQL injection followed by SSH brute force
- Explainable severity score (LOW to CRITICAL)
- LLM agent (Ollama, llama3.2:3b) with a safe tool allow-list
- Guardrails: playbook actions always included, code (not the LLM) fills in tool arguments, destructive actions need human approval, all actions logged
- Falls back to playbook logic if no LLM is running
- Static HTML dashboard

## Run it

Requires Python 3.11+. No packages to install.

```
python data/generate_sample_logs.py
python data/generate_web_logs.py
python main.py --no-llm --yes
python dashboard.py
```

To use the real AI model, install [Ollama](https://ollama.com), run `ollama pull llama3.2:3b`, then run `python main.py` without `--no-llm`.

## Project structure

| Folder | Purpose |
|---|---|
| `parsers/` | Log parsers |
| `rules/` | Detection and correlation rules |
| `app/` | Database and severity scoring |
| `agent/` | LLM agent, playbooks, tools |
| `data/` | Sample log generators |

## Note

All response actions are simulated. Logs are generated sample data.

## Roadmap

- RAG over MITRE ATT&CK knowledge
- Case memory from past incidents
- Evaluation of detection and agent quality
- Real log datasets
- Live dashboard

![Dashboard](docs/dashboard.png)