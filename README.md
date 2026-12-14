# SafeLog AI

Analyze production-style logs with AI **without the AI ever seeing raw logs**.

Raw logs often contain emails, IPs, tokens, internal hostnames and customer IDs. SafeLog AI
sanitizes them, compresses the logs into a short pattern summary, double-checks nothing sensitive
remains, and only then asks a **local** model (Ollama) for root-cause hypotheses.

```
Raw logs -> Sanitizer -> Pattern extractor -> Token estimator -> Safety gate -> Local LLM -> Human validation
```

Example result on the bundled fake incident: **~17,800 tokens of raw logs -> ~420 tokens sent (97% smaller)**,
with the DB-timeout incident still clearly visible in the summary.

## Features
- Regex sanitizer with **stable placeholders** (`<IP_1>` is always the same IP) so correlation survives
- Pattern extraction: 500 lines become a ranked top-10 (severity first, then frequency)
- Token estimate and budget check
- **Safety gate:** the final prompt is re-scanned; if anything sensitive remains, nothing is sent (tested)
- Local-only AI via Ollama, plus `--dry-run` to see exactly what would be sent
- 15 unit/integration tests, ruff linting, GitHub Actions CI, Docker and docker-compose

## Quick start

```bash
git clone <your-repo-url> && cd safelog-ai
pip install -r requirements.txt

# 1) Without AI (no Ollama needed): see the whole pipeline and the exact prompt
python -m safelog demo --dry-run

# 2) With a local model
ollama pull mistral
python -m safelog demo
```

Outputs land in `data/` (gitignored): `raw.log`, `sanitized.log`, `summary.txt`, `report.md`, `mapping.json`.

Run stages one at a time:

```bash
python -m safelog generate --lines 500
python -m safelog sanitize
python -m safelog patterns
python -m safelog investigate --dry-run
```

### Docker

```bash
docker compose up -d ollama
docker compose exec ollama ollama pull mistral
docker compose run --rm safelog demo
```

## Tests

```bash
pip install -r requirements-dev.txt
ruff check . && pytest -q
```

## Project layout

```
safelog/        generator, sanitizer, patterns, tokens, investigator, cli
tests/          pytest suite
docs/           architecture.md (diagram, design decisions, threat model)
.github/        CI workflow
```

See [docs/architecture.md](docs/architecture.md) for design decisions and limitations.

## Limitations
Regex sanitizing is not perfect; review rules for your own log formats. This repo uses
**fake data only**. Do not feed real production logs into any tool your company has not approved.

## Roadmap
- [ ] More rules (names, cloud account IDs, custom formats) with a config file
- [ ] CloudWatch Logs / S3 input
- [ ] Real tokenizer instead of the heuristic
- [ ] Optional Slack or Jira output

## Acknowledgements
The general idea of "sanitize before sending logs to an LLM" was inspired by a YouTube walkthrough
on the topic. The code, architecture and tests in this repository are written from scratch.

## License
MIT
