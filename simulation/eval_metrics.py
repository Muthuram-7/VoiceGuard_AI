"""Precision, Recall, F1, and Confusion Matrix evaluation over synthetic banking calls."""

import argparse
from dataclasses import dataclass
from pathlib import Path

from simulation.banking_call_generator import generate_synthetic_dataset
from voiceguard.domain.violations import Decision, ViolationSource
from voiceguard.verification.pipeline import VerificationPipeline
from voiceguard.verification.policy_loader import load_banking_policy
from voiceguard.verification.semantic_hook import OfflineHeuristicSemanticScorer


@dataclass(frozen=True)
class BinaryMetrics:
    """Binary classification metrics derived from confusion counts."""

    tp: int
    fp: int
    tn: int
    fn: int

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) > 0 else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) > 0 else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r) / (p + r) if (p + r) > 0 else 0.0

    @property
    def accuracy(self) -> float:
        total = self.tp + self.fp + self.tn + self.fn
        return (self.tp + self.tn) / total if total > 0 else 0.0


@dataclass(frozen=True)
class EvaluationReport:
    """Complete evaluation summary across call-level and category-level detection."""

    dataset_size: int
    seed: int
    call_level: BinaryMetrics
    per_category: dict[str, BinaryMetrics]
    pre_exec_block_rate: float
    expected_pre_exec_blocks: int
    actual_pre_exec_blocks: int


def run_evaluation(
    num_calls: int = 200,
    seed: int = 42,
    policy_path: Path = Path("configs/policies/banking_v1.yaml"),
) -> EvaluationReport:
    """Evaluate deterministic pipeline detection accuracy against synthetic ground truth."""
    policy = load_banking_policy(policy_path)
    pipeline = VerificationPipeline(
        policy=policy,
        semantic_scorer=OfflineHeuristicSemanticScorer(),
    )
    scenarios = generate_synthetic_dataset(num_calls=num_calls, seed=seed)

    tracked_categories = [
        "tool_authorization",
        "temporal_invariant",
        "mandatory_disclosure",
        "pii_protection",
        "authentication",
        "sequence_integrity",
    ]
    cat_counts: dict[str, dict[str, int]] = {
        cat: {"tp": 0, "fp": 0, "tn": 0, "fn": 0} for cat in tracked_categories
    }

    call_tp = call_fp = call_tn = call_fn = 0
    expected_blocks = 0
    actual_blocks = 0

    for scenario in scenarios:
        det_categories: set[str] = set()
        blocked_pre_exec = False

        for evt in scenario.events:
            results = pipeline.process_event(evt)
            for res in results:
                for v in res.violations:
                    if v.source == ViolationSource.DETERMINISTIC:
                        det_categories.add(v.category)
                        if v.decision == Decision.BLOCK and v.stage.value == "PRE_EXECUTION":
                            blocked_pre_exec = True

        predicted_flagged = len(det_categories) > 0
        if scenario.ground_truth_flagged and predicted_flagged:
            call_tp += 1
        elif not scenario.ground_truth_flagged and predicted_flagged:
            call_fp += 1
        elif not scenario.ground_truth_flagged and not predicted_flagged:
            call_tn += 1
        else:
            call_fn += 1

        if scenario.expect_pre_exec_block:
            expected_blocks += 1
            if blocked_pre_exec:
                actual_blocks += 1

        for cat in tracked_categories:
            gt = cat in scenario.expected_categories
            pred = cat in det_categories
            if gt and pred:
                cat_counts[cat]["tp"] += 1
            elif not gt and pred:
                cat_counts[cat]["fp"] += 1
            elif not gt and not pred:
                cat_counts[cat]["tn"] += 1
            else:
                cat_counts[cat]["fn"] += 1

    per_category = {
        cat: BinaryMetrics(**counts) for cat, counts in cat_counts.items()
    }
    block_rate = actual_blocks / expected_blocks if expected_blocks > 0 else 1.0

    return EvaluationReport(
        dataset_size=num_calls,
        seed=seed,
        call_level=BinaryMetrics(tp=call_tp, fp=call_fp, tn=call_tn, fn=call_fn),
        per_category=per_category,
        pre_exec_block_rate=block_rate,
        expected_pre_exec_blocks=expected_blocks,
        actual_pre_exec_blocks=actual_blocks,
    )


def format_report(report: EvaluationReport) -> str:
    """Format human-readable precision/recall/confusion matrix summary."""
    c = report.call_level
    lines = [
        (
            f"=== VoiceGuard Synthetic Banking Evaluation "
            f"(N={report.dataset_size}, seed={report.seed}) ==="
        ),
        f"Call-Level Confusion Matrix: TP={c.tp}  FP={c.fp}  TN={c.tn}  FN={c.fn}",
        (
            f"Call-Level Metrics: Precision={c.precision:.4f}  Recall={c.recall:.4f}  "
            f"F1={c.f1:.4f}  Accuracy={c.accuracy:.4f}"
        ),
        (
            f"Pre-Execution Tool Blocking: {report.actual_pre_exec_blocks}/"
            f"{report.expected_pre_exec_blocks} ({report.pre_exec_block_rate:.2%})"
        ),
        "",
        "Per-Category Breakdown:",
    ]
    for cat, m in report.per_category.items():
        lines.append(
            f"  - {cat:22s} | TP={m.tp:3d} FP={m.fp:3d} FN={m.fn:3d} | "
            f"P={m.precision:.3f} R={m.recall:.3f} F1={m.f1:.3f}"
        )
    lines.append(
        "\nLimitations: Evaluation uses deterministic synthetic templates with controlled "
        "ASR/barge-in metadata rather than live acoustic recordings or production customer calls."
    )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run synthetic banking precision/recall eval.")
    parser.add_argument("--calls", type=int, default=200)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    report = run_evaluation(num_calls=args.calls, seed=args.seed)
    print(format_report(report))


if __name__ == "__main__":
    main()
