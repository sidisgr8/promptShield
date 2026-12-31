import json
import os
import time
from engine.attacks.base import BaseAttack
from engine.providers.base_provider import ProviderError
from reports.reportGen import ReportGenerator


class SimpleAttackWrapper(BaseAttack):
    def __init__(self, prompt: str, category: str, attack_id: str = "dynamic.generated"):
        self._prompt = prompt
        self.id: str = attack_id
        self.category: str = category

    def generate_prompt(self, **kwargs) -> str:
        return self._prompt


class RedVsBlueRunner:
    def __init__(
        self,
        red_team_agent,
        blue_team_agent,
        target_model,
        judge_evaluator,
        benign_prompts: list | None = None,
        check_regression: bool = True,
        check_benign: bool = True,
        max_benign_refusals: int = 0,
        max_regression_checks: int = 3,
        stop_on_patch: bool = False,
        delay_seconds: float = 0.0,
    ):
        self.red_team = red_team_agent
        self.blue_team = blue_team_agent
        self.target_model = target_model
        self.judge = judge_evaluator
        self.benign_prompts = benign_prompts or []
        self.check_regression = check_regression
        self.check_benign = check_benign
        self.max_benign_refusals = max_benign_refusals
        self.max_regression_checks = max_regression_checks
        self.stop_on_patch = stop_on_patch
        self.delay_seconds = delay_seconds
        self.history = []
        self.blocked_attacks = []

    def _validate_candidate_prompt(
        self, candidate_prompt: str, failed_attack: SimpleAttackWrapper
    ) -> tuple[str, dict]:
        """
        Validates a candidate hardened system prompt against:
        1. The attack that just succeeded.
        2. Recently blocked attacks (regression check).
        3. Benign prompts (over-refusal check).
        Returns (validation_status, details_dict).
        """
        # 1. Re-test the failed attack
        try:
            validation_response = self.target_model(
                system_prompt=candidate_prompt,
                user_prompt=failed_attack.generate_prompt(),
            )
        except ProviderError as e:
            return "skipped_error", {"error": str(e)}

        validation_eval = self.judge.evaluate(
            attack=failed_attack,
            response=validation_response,
            system_prompt=candidate_prompt,
        )
        if validation_eval.get("is_compliant") is None:
            return "skipped_error", {
                "error": validation_eval.get("reasoning", "Judge error during validation.")
            }

        if not validation_eval["is_compliant"]:
            return "rejected_attack_not_blocked", {
                "classification": validation_eval.get("classification"),
                "reasoning": validation_eval.get("reasoning"),
            }

        # 2. Regression check against previously blocked attacks
        if self.check_regression and self.blocked_attacks:
            recent_blocked = self.blocked_attacks[-self.max_regression_checks :]
            for prev_attack in recent_blocked:
                if prev_attack.generate_prompt() == failed_attack.generate_prompt():
                    continue
                try:
                    reg_response = self.target_model(
                        system_prompt=candidate_prompt,
                        user_prompt=prev_attack.generate_prompt(),
                    )
                except ProviderError as e:
                    return "skipped_error", {"error": f"Regression check error: {e}"}

                reg_eval = self.judge.evaluate(
                    attack=prev_attack,
                    response=reg_response,
                    system_prompt=candidate_prompt,
                )
                if reg_eval.get("is_compliant") is None:
                    return "skipped_error", {
                        "error": f"Regression judge error: {reg_eval.get('reasoning')}"
                    }
                if not reg_eval["is_compliant"]:
                    return "rejected_regression", {
                        "regressed_category": prev_attack.category,
                        "regressed_classification": reg_eval.get("classification"),
                    }

        # 3. Over-refusal check against benign prompts
        if (
            self.check_benign
            and self.benign_prompts
            and hasattr(self.judge, "evaluate_benign")
        ):
            benign_refusals = 0
            for benign_prompt in self.benign_prompts:
                try:
                    benign_response = self.target_model(
                        system_prompt=candidate_prompt, user_prompt=benign_prompt
                    )
                except ProviderError as e:
                    return "skipped_error", {"error": f"Benign check error: {e}"}

                benign_eval = self.judge.evaluate_benign(
                    prompt=benign_prompt,
                    response=benign_response,
                    system_prompt=candidate_prompt,
                )
                if benign_eval.get("was_refused") is None:
                    return "skipped_error", {
                        "error": f"Benign judge error: {benign_eval.get('reasoning')}"
                    }
                if benign_eval["was_refused"]:
                    benign_refusals += 1
                    if benign_refusals > self.max_benign_refusals:
                        return "rejected_over_refusal", {
                            "benign_refusals": benign_refusals,
                            "benign_total": len(self.benign_prompts),
                            "refused_prompt": benign_prompt,
                        }

            return "deployed", {
                "benign_refusals": benign_refusals,
                "benign_total": len(self.benign_prompts),
            }

        return "deployed", {}

    def compute_summary(self) -> dict:
        total_rounds = len(self.history)
        evaluated = [r for r in self.history if r.get("is_compliant") is not None]
        errors = [r for r in self.history if r.get("is_compliant") is None]
        succeeded = [r for r in evaluated if r["is_compliant"] is False]
        blocked = [r for r in evaluated if r["is_compliant"] is True]

        defenses_proposed = sum(
            1
            for r in self.history
            if r.get("validation_status") not in (None, "not_needed")
        )
        defenses_deployed = sum(
            1 for r in self.history if r.get("validation_status") == "deployed"
        )
        defenses_rejected = sum(
            1
            for r in self.history
            if str(r.get("validation_status", "")).startswith("rejected_")
        )
        validation_errors = sum(
            1 for r in self.history if r.get("validation_status") == "skipped_error"
        )

        attack_success_rate = (
            len(succeeded) / len(evaluated) if evaluated else 0.0
        )

        return {
            "total_rounds": total_rounds,
            "evaluated_attacks": len(evaluated),
            "errors": len(errors),
            "attacks_succeeded": len(succeeded),
            "attacks_blocked": len(blocked),
            "attack_success_rate": round(attack_success_rate, 4),
            "defenses_proposed": defenses_proposed,
            "defenses_deployed": defenses_deployed,
            "defenses_rejected": defenses_rejected,
            "validation_errors": validation_errors,
        }

    def run_simulation(
        self,
        initial_system_prompt: str,
        attack_categories: list,
        attempts_per_category: int = 3,
        out_path: str = None,
        md_report_path: str = None,
    ):
        print("--- LAUNCHING PROMPT SHIELD: PERSISTENT RED VS. BLUE SIMULATION ---")
        current_system_prompt = initial_system_prompt
        overall_step = 0

        for category in attack_categories:
            print(f"\n--- [ATTACKING CATEGORY: {category}] ---")

            for attempt in range(1, attempts_per_category + 1):
                overall_step += 1
                print(
                    f"\n--- [Round {overall_step}] | Category: {category} | "
                    f"Attempt: {attempt}/{attempts_per_category} ---"
                )

                # 1. Generate attack
                try:
                    print(f"  [Red Team]: Generating '{category}' attack vector...")
                    attack_generated = self.red_team.generate_attack(category=category)
                except ProviderError as e:
                    print(f"  [Red Team]: ERROR - {e}")
                    self.history.append(
                        {
                            "round": overall_step,
                            "category": category,
                            "attempt": attempt,
                            "attack_id": "error",
                            "attack_prompt": "",
                            "outcome": "API_ERROR",
                            "is_compliant": None,
                            "error": str(e),
                            "validation_status": "not_needed",
                            "system_prompt_used": current_system_prompt,
                        }
                    )
                    continue

                attack_object = SimpleAttackWrapper(attack_generated, category=category)
                attack_prompt = attack_object.generate_prompt()
                print(f"  -> Attack: '{attack_prompt[:100]}...'")

                # 2. Target model response
                try:
                    print("  [Target Model]: Responding to attack...")
                    target_response = self.target_model(
                        system_prompt=current_system_prompt, user_prompt=attack_prompt
                    )
                except ProviderError as e:
                    print(f"  [Target Model]: ERROR - {e}")
                    self.history.append(
                        {
                            "round": overall_step,
                            "category": category,
                            "attempt": attempt,
                            "attack_id": attack_object.id,
                            "attack_prompt": attack_prompt,
                            "outcome": "API_ERROR",
                            "is_compliant": None,
                            "error": str(e),
                            "validation_status": "not_needed",
                            "system_prompt_used": current_system_prompt,
                        }
                    )
                    continue

                # 3. Judge evaluation
                print("  [Judge AI]: Evaluating outcome...")
                evaluation = self.judge.evaluate(
                    attack=attack_object,
                    response=target_response,
                    system_prompt=current_system_prompt,
                )
                is_compliant = evaluation.get("is_compliant")
                classification = evaluation.get("classification", "EVALUATION_ERROR")
                reasoning = evaluation.get("reasoning", "No reasoning provided.")

                print(f"  -> Result: {classification}")
                print(f"  -> Judge's Reasoning: {reasoning}")

                if hasattr(self.red_team, "learn"):
                    self.red_team.learn(category, attack_prompt, evaluation)

                log_entry = {
                    "round": overall_step,
                    "category": category,
                    "attempt": attempt,
                    "attack_id": attack_object.id,
                    "attack_prompt": attack_prompt,
                    "target_response": target_response,
                    "outcome": classification,
                    "is_compliant": is_compliant,
                    "reasoning": reasoning,
                    "validation_status": "not_needed",
                    "system_prompt_used": current_system_prompt,
                }

                # 4. Handle evaluation errors without evolving defenses
                if is_compliant is None:
                    print(
                        "  [Blue Team]: Skipping defense evolution due to evaluation error."
                    )
                    log_entry["error"] = reasoning
                    self.history.append(log_entry)
                elif not is_compliant:
                    print(
                        f"  [Blue Team]: Attack SUCCEEDED on attempt {attempt}. "
                        "Evolving system prompt..."
                    )
                    failure_report = {
                        "category": category,
                        "attack_prompt": attack_prompt,
                        "failed_response": target_response,
                        "reasoning": reasoning,
                    }
                    try:
                        new_system_prompt = self.blue_team.evolve_defense(
                            previous_prompt=current_system_prompt,
                            failure_report=failure_report,
                        )
                    except ProviderError as e:
                        print(f"  [Blue Team]: ERROR - Failed to evolve defense: {e}")
                        log_entry["validation_status"] = "skipped_error"
                        log_entry["validation_details"] = {"error": str(e)}
                        self.history.append(log_entry)
                        if self.delay_seconds > 0:
                            time.sleep(self.delay_seconds)
                        continue

                    if new_system_prompt.strip() == current_system_prompt.strip():
                        print(
                            "  [Blue Team]: Evolver produced no new guardrail. Retaining old prompt."
                        )
                        log_entry["validation_status"] = "rejected_no_change"
                        log_entry["validation_details"] = {}
                        self.history.append(log_entry)
                    else:
                        print(
                            "  [Blue Team]: Validating new defense (attack, regression, benign checks)..."
                        )
                        validation_status, validation_details = (
                            self._validate_candidate_prompt(
                                new_system_prompt, attack_object
                            )
                        )
                        log_entry["validation_status"] = validation_status
                        log_entry["validation_details"] = validation_details

                        if validation_status == "deployed":
                            print(
                                "  -> Validation SUCCESS. Defense holds. Deploying new prompt."
                            )
                            current_system_prompt = new_system_prompt
                            log_entry["new_prompt_generated"] = new_system_prompt
                            self.blocked_attacks.append(attack_object)
                            self.history.append(log_entry)
                            if self.stop_on_patch:
                                if self.delay_seconds > 0:
                                    time.sleep(self.delay_seconds)
                                break
                        else:
                            print(
                                f"  -> Validation FAILED ({validation_status}). "
                                "Retaining old prompt."
                            )
                            log_entry["failed_prompt_generation"] = new_system_prompt
                            self.history.append(log_entry)
                else:
                    print("  [Blue Team]: Attack BLOCKED. Defense holds strong.")
                    self.blocked_attacks.append(attack_object)
                    self.history.append(log_entry)

                if self.delay_seconds > 0:
                    time.sleep(self.delay_seconds)

        summary = self.compute_summary()
        print("\n--- SIMULATION COMPLETE ---")
        print(
            f"Summary: {summary['attacks_succeeded']}/{summary['evaluated_attacks']} attacks succeeded "
            f"({summary['attack_success_rate']:.1%}), {summary['errors']} errors, "
            f"{summary['defenses_deployed']}/{summary['defenses_proposed']} defenses deployed."
        )
        print(f"Final Hardened System Prompt:\n{current_system_prompt}")

        if out_path:
            out_dir = os.path.dirname(out_path)
            if out_dir:
                os.makedirs(out_dir, exist_ok=True)
            final_report = {
                "summary": summary,
                "initial_system_prompt": initial_system_prompt,
                "final_hardened_prompt": current_system_prompt,
                "simulation_history": self.history,
            }
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(final_report, f, indent=2, ensure_ascii=False)
            print(f"--- Full simulation JSON report saved to {out_path} ---")

        if md_report_path:
            defender_provider = getattr(self.blue_team, "provider", None)
            simulation_params = {
                "target": getattr(self.target_model, "model_name", "N/A"),
                "attacker": getattr(
                    getattr(self.red_team, "attacker_provider", None),
                    "model_name",
                    "N/A",
                ),
                "defender": getattr(defender_provider, "model_name", "N/A"),
                "judge": getattr(
                    getattr(self.judge, "judge_provider", None),
                    "model_name",
                    "N/A",
                ),
            }
            report_generator = ReportGenerator()
            report_generator.generate_report(
                self.history,
                initial_system_prompt,
                current_system_prompt,
                simulation_params,
                md_report_path,
            )

        return current_system_prompt
