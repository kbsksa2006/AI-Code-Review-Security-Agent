# AI Code Review & Security Agent

Inspired by: GitHub Copilot code review, Amazon CodeGuru, Microsoft Security Copilot

Reviews GitHub pull requests with three layers (rule scanner, Bandit/Ruff, LLM), comments only on changed lines, ranks findings by severity and posts inline review comments.

## Why this project matters
Manual review misses security issues in large pull requests. Combining deterministic rules, static tools and an LLM, then grounding every result to the exact changed line, gives fast, consistent and low-noise reviews.

## Architecture
![Architecture](docs/Code-Review-Security-Agent-Architecture.png)

Full documentation: [docs/Code-Review-Security-Agent-Documentation.pdf](docs/Code-Review-Security-Agent-Documentation.pdf)

## Tech stack
Python, GitHub REST API, FastAPI, Bandit, Ruff, LLM API

## How to run
```bash
pip install -r requirements.txt
python code_review_agent.py eval
git diff main > change.patch
python code_review_agent.py review-diff --diff change.patch --workdir . --no-llm
python code_review_agent.py review-pr --repo owner/name --pr 12 --post
```
Set `GITHUB_TOKEN` and `ANTHROPIC_API_KEY` (and optionally `LLM_MODEL`). A CI example is in `.github/workflows/review.yml`.

## Evaluation
`python code_review_agent.py eval` tests the rule layer on built-in snippets. These were written together with the rules, so for a real benchmark run the agent on vulnerable-code datasets and report your results here.

## License
MIT
