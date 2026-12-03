# SOC AI Agent

![Dashboard](docs/dashboard.png)

An AI-assisted security operations pipeline. It reads logs from two sources, detects and correlates attacks, scores their severity, and uses a local LLM agent to explain each incident and recommend a response. Dangerous actions need human approval.

## What it does

```
Logs (SSH auth.log, nginx access.log)
  -> Parsers (one common event format)
  -> Detection rules + correlation
  -> Case memory (has this attacker been here before?)
  -> Severity score (explainable points)
  -> RAG: retrieve relevant security knowledge
  -> LLM agent (local, via Ollama) explains and proposes actions
  -> Human approval for dangerous actions
  -> Response tools (simulated) + case memory update
  -> HTML dashboard
```

## Features

- **Detection**: SSH brute force (fast and slow), SQL injection, web directory scanning, mapped to MITRE ATT&CK (T1110, T1190, T1595)
- **Correlation**: brute force followed by a successful login (T1078); web scanning + SQL injection followed by SSH brute force (multi-stage attack)
- **Explainable severity**: every score lists the reasons for its points
- **RAG**: retrieves relevant sections from a knowledge base (BM25 search) and puts them in the LLM prompt; the dashboard shows which sources were used
- **Case memory**: remembers past incidents per attacker IP; repeat offenders are escalated and the history is given to the LLM
- **Safe agent design**: the LLM can only choose from an allow-list of tools, the code (not the LLM) fills in tool arguments, playbook actions are always included, destructive actions need human approval, and all actions are logged
- **Offline fallback**: works without an LLM using playbook logic
- **Evaluation**: 12 labelled test scenarios with precision, recall and F1

## Run it

Requires Python 3.11 or newer. No packages to install.

```
python data/generate_sample_logs.py
python data/generate_web_logs.py
python main.py --no-llm --yes
python dashboard.py
python evaluate.py
```

Use the real AI model: install [Ollama](https://ollama.com), run `ollama pull llama3.2:3b`, then run `python main.py` without `--no-llm`.

Try the case memory (the same attacker returns the next day):

```
python main.py --reset-memory --no-llm --yes
python data/generate_sample_logs.py 1
python data/generate_web_logs.py 1
python main.py --no-llm --yes
```

## Evaluation

12 hand-written scenarios, including benign cases such as typos and broken links.

| | First version | After fixes |
|---|---|---|
| Scenarios passed | 8/10 | 12/12 |
| False alarms | 1 | 0 |
| Missed attacks | 1 | 0 |
| F1 score | 0.91 | 1.00 |

The first evaluation found a false alarm (an admin mistyping a password) and a missed low-and-slow brute force. Both were fixed and covered by new tests. Details: [docs/EVALUATION.md](docs/EVALUATION.md).

## Limitations

- Logs are generated sample data, and all response actions are simulated
- The test scenarios were written by me, so 1.00 does not mean it will score 1.00 on real traffic
- The small local model (3B) is inconsistent, which is why the playbook guardrail exists
- RAG uses word matching, not meaning-based (vector) search

## Roadmap

- Vector search with embeddings (ChromaDB)
- Test on real public log datasets
- Live dashboard that updates as logs arrive

## Structure

| Folder | Purpose |
|---|---|
| `parsers/` | Log parsers |
| `rules/` | Detection and correlation rules |
| `app/` | Database and severity scoring |
| `agent/` | LLM agent, RAG, memory, playbooks, tools |
| `knowledge/` | Security knowledge base used by RAG |
| `data/` | Sample log generators |
| `docs/` | Architecture notes and evaluation report |