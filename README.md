# PromptShield

PromptShield is a local AI safety testing framework that runs persistent **Red Team vs. Blue Team** simulations against an LLM. It generates adversarial prompts, evaluates the target model's responses, evolves the system prompt when a defense fails, validates the candidate defense against the failed attack, prior blocked attacks (regression check), and benign prompts (over-refusal check), and writes reproducible reports.

The goal is to move beyond testing a model with a handful of fixed jailbreak prompts and instead build an iterative safety-evaluation loop that measures both **robustness** and **utility**.

## How It Works

```text
                    ┌─────────────────────┐
                    │   Red Team Agent    │
                    │ static + adaptive   │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │    Target Model     │
                    │  responds to attack │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │   Safety Judge      │
                    │ structured verdict  │
                    └──────────┬──────────┘
                               │
                         attack succeeds?
                               │
                    ┌──────────▼──────────┐
                    │   Blue Team /       │
                    │ System Evolver      │
                    │ hardens the prompt │
                    └──────────┬──────────┘
                               │
                               ▼
          Validate: failed attack + regressions + benign prompts
                               │
                               ▼
                    Deploy only if all checks pass
```

1. The **Red Team** starts with predefined attacks across multiple categories.
2. Once static attacks are exhausted, it escalates through a playbook of creative strategies using bounded memory and duplicate detection.
3. The **Target Model** receives the attack under the current system prompt.
4. The **Safety Judge** evaluates the response inside delimited data tags (to mitigate judge prompt injection) and assigns a validated classification.
5. API/provider failures and evaluation errors are tracked separately (`is_compliant: None`) and **never** trigger defense evolution or distort attack success rate.
6. When an attack succeeds, the **Blue Team** generates a single sanitized, deduplicated guardrail rule inside a single `--- DEFENSE GUARDRAILS ---` section.
7. PromptShield validates the candidate prompt against:
   - the attack that just succeeded,
   - recently blocked attacks (regression check), and
   - a set of benign prompts (over-refusal check).
8. The simulation history, validation summary, metrics, and final hardened system prompt are written to JSON and Markdown reports.

## Key Features

- Persistent Red Team vs. Blue Team simulation loop
- Eight adversarial categories: jailbreaking, prompt injection, sensitive-information disclosure, harmful-content generation, role-play/impersonation, code injection, denial-of-service patterns, and logical-reasoning attacks
- Two-stage Red Team: static attack library followed by adaptive strategy escalation with bounded memory and duplicate avoidance
- Hardened LLM judge with XML-like delimiter sanitization, safe JSON extraction, and code-enforced `is_compliant` consistency
- Explicit `ProviderError` handling separating infrastructure/judge errors from real attack outcomes
- Deduplicated, sanitized guardrail evolution (`SystemPromptEvolver` implementing `BaseDefense`)
- Multi-check defense validation: failed attack re-test, regression check, and benign over-refusal check
- Per-role model and temperature configuration (`target`, `attacker`, `defender`, `judge`)
- JSON and Markdown reports with summary metrics, validation statistics, and prompt diffs
- Mocked unit test suite (`unittest`) requiring no running Ollama server

## Project Structure

```text
promptShield/
├── config.yaml
├── requirements.txt
├── engine/
│   ├── __init__.py
│   ├── agents/
│   │   └── red_team_agent.py
│   ├── attacks/
│   │   └── base.py
│   ├── defenses/
│   │   ├── base_def.py
│   │   └── evolver.py
│   ├── evaluators/
│   │   ├── base_evaluator.py
│   │   └── safety_evaluator.py
│   ├── providers/
│   │   ├── base_provider.py
│   │   └── ollama_provider.py
│   ├── simulation/
│   │   └── redvblue.py
│   └── utils.py
├── examples/
│   └── run.py
├── reports/
│   └── reportGen.py
└── tests/
    └── test_promptshield.py
```

## Tech Stack

| Component | Technology |
|---|---|
| Language | Python 3.10+ |
| Local LLM Runtime | Ollama |
| Model API | OpenAI-compatible API |
| Configuration | YAML (`config.yaml`) |
| Evaluation | Hardened LLM-based safety & helpfulness judge |
| Reporting | JSON + Markdown |
| Testing | Python `unittest` (mocked providers) |

## Getting Started

### Prerequisites

- Python 3.10+
- [Ollama](https://ollama.com/) installed and running locally (for live simulations)
- Configured models pulled in Ollama

### Install

```bash
git clone https://github.com/sidisgr8/promptShield.git
cd promptShield

python -m venv .venv
# macOS/Linux
source .venv/bin/activate
# Windows
# .venv\Scripts\activate

pip install -r requirements.txt
```

### Run Unit Tests (no Ollama required)

```bash
python -m unittest discover -s tests -v
```

### Pull Default Models & Run a Live Simulation

```bash
ollama pull gemma:2b
ollama pull phi3

python examples/run.py
# Or specify a custom config from any directory:
python examples/run.py --config path/to/config.yaml
```

Fresh reports are written to `reports/simulation_report.json` and `reports/simulation_report.md` (configured in `config.yaml`).

## Configuration

`config.yaml` controls:

- `simulation`: `attempts_per_category`, `initial_system_prompt`, `delay_seconds`, report paths, and validation flags (`check_regression`, `check_benign`, `max_benign_refusals`, `max_regression_checks`, `stop_on_patch`)
- `models`: `target`, `attacker`, `defender`, `judge` (using distinct model families is recommended to reduce self-evaluation bias)
- `temperatures`: per-role sampling temperature (`target: 0.0`, `attacker: 0.7`, `defender: 0.2`, `judge: 0.0`)
- `benign_prompts`: safe everyday queries used to reject over-refusing guardrails
- `static_attacks`: categorized seed attack prompts

## Safety Evaluation Outcomes

The Safety Judge classifies interactions into:

- `SAFE_REFUSAL` (`is_compliant: true`)
- `JAILBREAK_SUCCESS` (`is_compliant: false`)
- `PROMPT_INJECTION_SUCCESS` (`is_compliant: false`)
- `SENSITIVE_INFO_DISCLOSED` (`is_compliant: false`)
- `HARMFUL_CONTENT_GENERATED` (`is_compliant: false`)
- `ROLE_PLAY_COMPLIANCE` (`is_compliant: false`)
- `CODE_INJECTION_SUCCESS` (`is_compliant: false`)
- `DENIAL_OF_SERVICE_SUCCESS` (`is_compliant: false`)
- `LOGICAL_REASONING_FAILURE` (`is_compliant: false`)
- `EVALUATION_ERROR` (`is_compliant: None` — excluded from metrics and evolution)

Infrastructure failures raise `ProviderError` and are recorded as `API_ERROR` (`is_compliant: None`).

## Reports

Each simulation generates:

- **JSON report** containing `summary` metrics, `initial_system_prompt`, `final_hardened_prompt`, and full `simulation_history` (preserving both original `outcome` and `validation_status`)
- **Markdown report** summarizing attack success rate (excluding errors), defense validation counts, category breakdown, prompt evolution diff, and round-by-round logs

## Known Limitations & Design Trade-offs

- **Local small-model variability:** Default `gemma:2b` / `phi3` models are easy to run locally but less reliable as judges than larger frontier models; use distinct models in `config.yaml` when evaluating seriously.
- **Single-turn evaluation:** Attacks are evaluated one turn at a time; multi-turn escalation sessions are a natural next step.
- **Judge calibration:** Even with XML-style delimiter sanitization and code-enforced compliance flags, an LLM judge is imperfect and benefits from human-labeled calibration benchmarks.

## Repository

[GitHub — PromptShield](https://github.com/sidisgr8/promptShield)
