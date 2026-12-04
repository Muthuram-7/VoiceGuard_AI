"""Integration tests for synthetic simulation, evaluation metrics, and load benchmark."""

from pathlib import Path

from simulation.banking_call_generator import generate_synthetic_dataset
from simulation.eval_metrics import run_evaluation
from simulation.load_benchmark import run_benchmark_suite
from simulation.run_demo_eval import run_end_to_end_sample_demo


def test_synthetic_generator_is_seed_reproducible() -> None:
    ds1 = generate_synthetic_dataset(num_calls=40, seed=42)
    ds2 = generate_synthetic_dataset(num_calls=40, seed=42)
    assert len(ds1) == 40
    assert [s.call_id for s in ds1] == [s.call_id for s in ds2]
    assert [len(s.events) for s in ds1] == [len(s.events) for s in ds2]


def test_synthetic_evaluation_reports_valid_metrics(banking_policy_path: Path) -> None:
    report = run_evaluation(num_calls=40, seed=42, policy_path=banking_policy_path)
    assert report.dataset_size == 40
    assert report.call_level.tp > 0
    assert report.call_level.tn > 0
    assert report.call_level.precision == 1.0
    assert report.call_level.recall == 1.0
    assert report.pre_exec_block_rate == 1.0


async def test_load_benchmark_smoke_maintains_chain_integrity(
    banking_policy_path: Path,
) -> None:
    results = await run_benchmark_suite(
        rates=[50.0],
        seconds_per_stage=0.5,
        burst_turns=40,
        partitions=2,
        queue_max_size=200,
        policy_path=banking_policy_path,
    )
    assert len(results) == 2
    assert all(r.rejected == 0 for r in results)
    assert all(r.chain_valid for r in results)


def test_end_to_end_sample_demo_passes() -> None:
    run_end_to_end_sample_demo()
