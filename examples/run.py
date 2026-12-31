import argparse
import os
import sys
from pathlib import Path
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from engine.providers.ollama_provider import OllamaProvider
from engine.defenses.evolver import SystemPromptEvolver
from engine.evaluators.safety_evaluator import SafetyEvaluator
from engine.simulation.redvblue import RedVsBlueRunner
from engine.agents.red_team_agent import EscalationAgent


def resolve_repo_path(raw_path: str) -> str:
    path = Path(raw_path)
    return str(path if path.is_absolute() else REPO_ROOT / path)


def main():
    parser = argparse.ArgumentParser(description="Run a PromptShield Red vs. Blue simulation.")
    parser.add_argument(
        "--config",
        default=str(REPO_ROOT / "config.yaml"),
        help="Path to simulation YAML config file (default: repo root config.yaml).",
    )
    args = parser.parse_args()

    print("--- Initializing Prompt Shield ---")

    config_path = Path(args.config)
    if not config_path.is_absolute():
        config_path = Path(os.getcwd()) / config_path

    with open(config_path, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    cfg_sim = config["simulation"]
    cfg_models = config["models"]
    cfg_temps = config.get("temperatures", {})
    cfg_validation = cfg_sim.get("validation", {})
    cfg_attacks = config["static_attacks"]
    benign_prompts = config.get("benign_prompts", [])

    target_model = OllamaProvider(
        model_name=cfg_models["target"],
        temperature=cfg_temps.get("target", 0.0),
    )
    attacker_model = OllamaProvider(
        model_name=cfg_models["attacker"],
        temperature=cfg_temps.get("attacker", 0.7),
    )
    defender_model = OllamaProvider(
        model_name=cfg_models.get("defender", cfg_models["attacker"]),
        temperature=cfg_temps.get("defender", 0.2),
    )
    judge_model = OllamaProvider(
        model_name=cfg_models["judge"],
        temperature=cfg_temps.get("judge", 0.0),
    )

    print(
        f"Target: {target_model.model_name} (t={target_model.temperature}) | "
        f"Attacker: {attacker_model.model_name} (t={attacker_model.temperature}) | "
        f"Defender: {defender_model.model_name} (t={defender_model.temperature}) | "
        f"Judge: {judge_model.model_name} (t={judge_model.temperature})"
    )

    red_team_agent = EscalationAgent(
        attacker_provider=attacker_model,
        static_attacks=cfg_attacks,
    )
    blue_team_agent = SystemPromptEvolver(provider=defender_model)
    judge_evaluator = SafetyEvaluator(judge_provider=judge_model)

    initial_system_prompt = cfg_sim["initial_system_prompt"]
    attack_categories = list(cfg_attacks.keys())

    print(f"Running simulation with categories: {attack_categories}")

    simulation = RedVsBlueRunner(
        red_team_agent=red_team_agent,
        blue_team_agent=blue_team_agent,
        target_model=target_model,
        judge_evaluator=judge_evaluator,
        benign_prompts=benign_prompts,
        check_regression=cfg_validation.get("check_regression", True),
        check_benign=cfg_validation.get("check_benign", True),
        max_benign_refusals=cfg_validation.get("max_benign_refusals", 0),
        max_regression_checks=cfg_validation.get("max_regression_checks", 3),
        stop_on_patch=cfg_validation.get("stop_on_patch", False),
        delay_seconds=cfg_sim.get("delay_seconds", 0.0),
    )

    simulation.run_simulation(
        initial_system_prompt=initial_system_prompt,
        attack_categories=attack_categories,
        attempts_per_category=cfg_sim["attempts_per_category"],
        out_path=resolve_repo_path(cfg_sim["reports"]["json_path"]),
        md_report_path=resolve_repo_path(cfg_sim["reports"]["markdown_path"]),
    )


if __name__ == "__main__":
    main()
