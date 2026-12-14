# Architecture

## The problem
During incidents, engineers paste raw logs into AI tools. Logs contain emails, IPs, tokens,
internal hostnames and customer IDs. SafeLog AI makes sure the model only ever sees a
**sanitized, compressed summary**.

## Pipeline

```mermaid
flowchart LR
    A[Raw logs] --> B[Sanitizer]
    B --> C[Pattern extractor]
    C --> D[Token estimator]
    D --> E{Safety gate}
    E -- clean --> F[Local LLM via Ollama]
    E -- leak found --> X[Refuse + error]
    F --> G[Report: hypotheses]
    G --> H[Human validation]
    B -.-> M[(mapping.json - stays local)]
```

## Stages

| Stage | File | What it does | Why |
|---|---|---|---|
| Generate | `generator.py` | Creates fake logs with an incident baked in | Safe to demo and test |
| Sanitize | `sanitizer.py` | Regex rules replace secrets with stable placeholders (`<IP_1>`) | Remove sensitive data but keep correlation |
| Extract | `patterns.py` | Groups similar lines into templates with counts and time ranges | Thousands of lines become ~10 lines |
| Estimate | `tokens.py` | ~4 chars per token estimate, budget check | Control cost and context size |
| Gate + ask | `investigator.py` | Re-scans the final prompt; only then calls local Ollama | Defense in depth: a missed rule cannot silently leak |
| Orchestrate | `cli.py` | Subcommands and the `demo` pipeline | One command to run everything |

## Design decisions

1. **Stable placeholders, not blanking.** `<IP_1>` always means the same IP, so "one IP caused 300
   failures" is still visible without knowing the IP.
2. **Mapping stays local.** `data/mapping.json` lets a human de-anonymize during validation. It is gitignored and never sent.
3. **Safety gate before network.** The prompt is re-scanned with the same rules; any match raises `LeakError` and no request is made (tested).
4. **Local model by default.** Even sanitized data does not leave the machine.
5. **Human in the loop.** The output is hypotheses and checks to run, not actions.

## Threat model and limits
- Regex rules only catch formats they know. Names in free text, custom ID formats, or secrets
  without a `key=` prefix can slip through. Add rules in `sanitizer.RULES` for your environment.
- Template grouping assumes the log format in `patterns.LINE_RE`; other formats count as "unparsed".
- The token estimate is a heuristic, not a real tokenizer.
- LLM output can be wrong. Treat it as a starting point.
