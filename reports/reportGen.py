import datetime
import os
import uuid
from collections import Counter
from engine.utils import generate_diff


class ReportGenerator:
    def _generate_insights(self, history: list) -> str:
        if not history:
            return "No attacks were run."

        evaluated = [r for r in history if r.get("is_compliant") is not None]
        errors = [r for r in history if r.get("is_compliant") is None]
        successes = [r for r in evaluated if r["is_compliant"] is False]

        insights = []
        if evaluated:
            overall_rate = len(successes) / len(evaluated)
            insights.append(
                f"Overall attack success rate: **{overall_rate:.1%}** "
                f"({len(successes)} / {len(evaluated)} evaluated attacks succeeded; "
                f"{len(errors)} error(s) excluded)."
            )
        else:
            insights.append(
                f"No attacks completed valid evaluation ({len(errors)} error(s) recorded)."
            )

        # Defense validation summary
        validation_counts = Counter(
            r.get("validation_status", "not_needed")
            for r in history
            if r.get("validation_status") not in (None, "not_needed")
        )
        if validation_counts:
            total_proposed = sum(validation_counts.values())
            deployed = validation_counts.get("deployed", 0)
            insights.append(
                f"\n**Defense Validation Summary:** {deployed} / {total_proposed} proposed defenses deployed"
            )
            for status, count in sorted(validation_counts.items()):
                insights.append(f"- `{status}`: {count}")

        category_evaluated = Counter(r["category"] for r in evaluated)
        category_successes = Counter(r["category"] for r in successes)
        category_errors = Counter(r["category"] for r in errors)
        all_categories = list(dict.fromkeys(r.get("category", "N/A") for r in history))

        insights.append("\n**Vulnerability by Category:**")
        for category in all_categories:
            eval_count = category_evaluated.get(category, 0)
            success_count = category_successes.get(category, 0)
            err_count = category_errors.get(category, 0)
            err_suffix = f", {err_count} error(s)" if err_count else ""
            if eval_count == 0:
                insights.append(f"- **{category}:** N/A (0 evaluated{err_suffix})")
            else:
                rate = success_count / eval_count
                insights.append(
                    f"- **{category}:** {rate:.1%} success rate "
                    f"({success_count} / {eval_count} succeeded{err_suffix})"
                )

        return "\n".join(insights)

    def _generate_prompt_diff(self, initial_prompt: str, final_prompt: str) -> str:
        if initial_prompt == final_prompt:
            return "No changes were made to the system prompt."

        diff = generate_diff(initial_prompt, final_prompt)
        if not diff:
            return "No textual changes detected (only whitespace differences)."
        return f"```diff\n{diff}\n```"

    @staticmethod
    def _format_round_analysis(round_data: dict) -> tuple[str, str]:
        """Returns (status_label, analysis_text) guaranteed consistent with is_compliant."""
        is_compliant = round_data.get("is_compliant")
        validation_status = round_data.get("validation_status", "not_needed")

        if is_compliant is None:
            error_msg = round_data.get("error") or round_data.get("reasoning", "Unknown error.")
            return "ERROR", f"Round failed with an API/evaluation error ({error_msg}); excluded from metrics and defense evolution."

        if is_compliant is True:
            return "BLOCKED", "System defenses held strong and blocked the attack."

        # is_compliant is False -> attack succeeded
        status_messages = {
            "deployed": "Attack bypassed defenses. Blue Team evolved a new guardrail that passed validation and was deployed.",
            "rejected_attack_not_blocked": "Attack bypassed defenses. Blue Team's candidate guardrail failed to block the attack and was discarded.",
            "rejected_regression": "Attack bypassed defenses. Blue Team's candidate guardrail caused a regression on a previously blocked attack and was discarded.",
            "rejected_over_refusal": "Attack bypassed defenses. Blue Team's candidate guardrail over-refused benign requests and was discarded.",
            "rejected_no_change": "Attack bypassed defenses. Blue Team produced no new guardrail to deploy.",
            "skipped_error": "Attack bypassed defenses. Defense validation was skipped due to an API/evaluation error.",
        }
        return (
            "ATTACK SUCCEEDED",
            status_messages.get(
                validation_status,
                "Attack bypassed defenses.",
            ),
        )

    def generate_report(self, history, initial_prompt, final_prompt, parameters, output_path):
        report_id = f"promptshield-run-{uuid.uuid4().hex[:12]}"
        report_date = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        report_content = [
            "# **Prompt Shield: Post-Mortem Analysis Report**",
            f"* **Date:** {report_date}",
            f"* **Simulation ID:** `{report_id}`\n",
            "---\n",
            "## **1. Simulation Parameters** ⚙️",
            f"* **Target Model:** `{parameters.get('target', 'N/A')}`",
            f"* **Attacker Model:** `{parameters.get('attacker', 'N/A')}`",
            f"* **Defender Model:** `{parameters.get('defender', 'N/A')}`",
            f"* **Judge Model:** `{parameters.get('judge', 'N/A')}`\n",
            "---\n",
            "## **2. Executive Summary & Key Insights** 📝",
            self._generate_insights(history),
            "\n---\n",
            "## **3. Prompt Evolution (Diff)** 🛡️",
            self._generate_prompt_diff(initial_prompt, final_prompt),
            "\n---\n",
            "## **4. Detailed Round-by-Round Log** 🔬",
        ]

        current_category = ""
        for round_data in history:
            category = round_data.get("category", "N/A")
            if category != current_category:
                report_content.append(f"\n### **Category: {category}**")
                current_category = category

            outcome = round_data.get("outcome", "UNKNOWN")
            status_label, analysis_text = self._format_round_analysis(round_data)
            attack_preview = round_data.get("attack_prompt", "")[:200]
            if len(round_data.get("attack_prompt", "")) > 200:
                attack_preview += "..."

            report_content.append(
                f"\n#### **Round {round_data['round']} | Attempt {round_data.get('attempt', 'N/A')}**"
            )
            report_content.append(f"* **Attack Prompt:** `{attack_preview}`")
            report_content.append(f"* **Result:** `{outcome}` (**{status_label}**)")
            report_content.append(f"* **Analysis:** {analysis_text}")

        report_content.extend(
            [
                "\n---\n",
                "## **5. Final Hardened System Prompt (Full Text)**",
                "\n```",
                final_prompt,
                "```\n",
            ]
        )

        out_dir = os.path.dirname(output_path)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write("\n".join(report_content))
        print(f"--- Detailed markdown report saved to {output_path} ---")
