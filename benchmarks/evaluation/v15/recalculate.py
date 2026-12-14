"""Recalculate the published v15 scores using only the two public input CSVs."""

from __future__ import annotations

import argparse
from collections import Counter
import csv
from fractions import Fraction
import json
from pathlib import Path
from typing import Iterable

DATA_DIR = Path(__file__).resolve().parent
BRANCHES = ("rag", "graphrag")
SCENARIOS = {
    "PS": "MSHTA–PowerShell",
    "AUTH": "Password spraying / AD",
    "NET": "Regsvr32–C2",
}
QUESTION_TYPES = {
    "Tra cứu trực tiếp", "Liên kết sự kiện", "Đối chiếu tri thức", "Giới hạn bằng chứng",
}
SCORES_FIELDS = (
    "question_id", "scenario", "question_type", "branch", "response_received",
    "validation_status", "tp", "fp", "fn", "answer_f1",
)
EVIDENCE_FIELDS = (
    "question_id", "scenario", "branch", "reference_claims", "supported_reference_claims",
    "supported_answer_claims", "unsupported_answer_claims", "claim_recall", "faithfulness",
)
PAIRED_FIELDS = ("question_id", "scenario", "rag_answer_f1", "graphrag_answer_f1",
                 "graphrag_minus_rag", "higher_f1")
SCENARIO_FIELDS = (
    "scenario", "scenario_name", "branch", "questions", "responses",
    "validator_passed", "validator_failed", "stopped_before_llm", "macro_answer_f1",
)
Pair = tuple[str, str]


def format_score(score: Fraction) -> str:
    return f"{float(score):.12f}"


def read_pairs(path: Path, fields: tuple[str, ...]) -> dict[Pair, dict[str, str]]:
    pairs = {}
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != list(fields):
            raise ValueError(f"{path.name}: unexpected CSV columns")
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f"{path.name}:{reader.line_num}: unexpected number of fields")
            question_id, branch = key = (row["question_id"], row["branch"])
            if branch not in BRANCHES or row["scenario"] != question_id.split("-", 1)[0] or key in pairs:
                raise ValueError(f"{path.name}:{reader.line_num}: invalid or duplicate pair {key}")
            pairs[key] = row
    return pairs


def counts(row: dict[str, str], *fields: str) -> tuple[int, ...]:
    values = tuple(int(row[field]) for field in fields)
    if any(value < 0 for value in values):
        raise ValueError(f"{row['question_id']}/{row['branch']}: negative count")
    return values


def checked_score(row: dict[str, str], field: str, calculated: Fraction) -> Fraction:
    if row[field] != format_score(calculated):
        raise ValueError(f"{row['question_id']}/{row['branch']}: {field} does not match counts")
    return calculated


def answer_score(row: dict[str, str]) -> Fraction:
    tp, fp, fn = counts(row, "tp", "fp", "fn")
    status = row["validation_status"]
    if row["question_type"] not in QUESTION_TYPES:
        raise ValueError(f"Unexpected question type for {row['question_id']}")
    if row["response_received"] == "true" and status in {"passed", "validation_failed"}:
        denominator = 2 * tp + fp + fn
        return checked_score(row, "answer_f1", Fraction(2 * tp, denominator) if denominator else Fraction())
    if row["response_received"] == "false" and row["branch"] == "graphrag" and not status and not (tp or fp):
        return checked_score(row, "answer_f1", Fraction())
    raise ValueError(f"{row['question_id']}/{row['branch']}: inconsistent response or validator status")


def context_scores(row: dict[str, str]) -> tuple[Fraction, Fraction]:
    references, supported_ref, supported, unsupported = counts(
        row, "reference_claims", "supported_reference_claims", "supported_answer_claims", "unsupported_answer_claims")
    if not 0 < references or supported_ref > references or not supported + unsupported:
        raise ValueError(f"{row['question_id']}/{row['branch']}: invalid context score counts")
    return (checked_score(row, "claim_recall", Fraction(supported_ref, references)),
            checked_score(row, "faithfulness", Fraction(supported, supported + unsupported)))


def macro(scores: Iterable[Fraction]) -> Fraction:
    values = list(scores)
    return sum(values, Fraction()) / len(values)


def summarize(directory: Path) -> tuple[dict, list[dict], list[dict]]:
    scores = read_pairs(directory / "scores_420.csv", SCORES_FIELDS)
    questions = [f"{scenario}-{n:03d}" for scenario in SCENARIOS for n in range(1, 71)]
    if scores.keys() != {(qid, branch) for qid in questions for branch in BRANCHES}:
        raise ValueError("Expected exactly 210 questions with both branches")
    if any(scores[qid, "rag"]["question_type"] != scores[qid, "graphrag"]["question_type"] for qid in questions):
        raise ValueError("Question types differ between branches")
    f1 = {key: answer_score(row) for key, row in scores.items()}
    responded = {key for key, row in scores.items() if row["response_received"] == "true"}
    paired_ids = [qid for qid in questions if all((qid, branch) in responded for branch in BRANCHES)]
    sample = read_pairs(directory / "evidence_review_21.csv", EVIDENCE_FIELDS)
    sample_ids = {qid for qid, _ in sample}
    if (sample.keys() != {(qid, branch) for qid in sample_ids for branch in BRANCHES}
            or Counter(qid.split("-")[0] for qid in sample_ids) != dict.fromkeys(SCENARIOS, 7)
            or not sample.keys() <= responded):
        raise ValueError("Expected exactly 21 paired sample questions, seven per scenario, with responses")
    context = {key: context_scores(row) for key, row in sample.items()}

    paired = []
    winners: Counter[str] = Counter()
    for qid in paired_ids:
        rag, graph = f1[qid, "rag"], f1[qid, "graphrag"]
        winner = "graphrag" if graph > rag else "rag" if rag > graph else "tie"
        winners[winner] += 1
        paired.append(dict(question_id=qid, scenario=scores[qid, "rag"]["scenario"],
                           rag_answer_f1=format_score(rag), graphrag_answer_f1=format_score(graph),
                           graphrag_minus_rag=format_score(graph - rag), higher_f1=winner))

    def coverage(ids: list[str], branch: str) -> dict:
        pairs = [(qid, branch) for qid in ids]
        statuses = Counter(scores[key]["validation_status"] for key in pairs)
        return dict(questions=len(pairs), responses=len(responded.intersection(pairs)),
                    validator_passed=statuses["passed"], validator_failed=statuses["validation_failed"],
                    stopped_before_llm=statuses[""],
                    macro_answer_f1=float(macro(f1[key] for key in pairs)))

    scenario_rows = [
        dict(scenario=scenario, scenario_name=name, branch=branch,
             **coverage([qid for qid in questions if qid.startswith(scenario + "-")], branch))
        for scenario, name in SCENARIOS.items() for branch in BRANCHES
    ]
    summary = dict(
        schema_version="benchmark-v15-public-evaluation/v1",
        answer_f1_scope="actual_answer.direct_answer",
        averaging="macro_per_question",
        no_response_answer_f1=0,
        all_questions=dict(
            question_count=len(questions), pair_count=len(scores), response_count=len(responded),
            branches={branch: coverage(questions, branch) for branch in BRANCHES}),
        paired_responses=dict(
            question_count=len(paired_ids),
            higher_f1_counts={label: winners[label] for label in (*BRANCHES, "tie")},
            macro_answer_f1={branch: float(macro(f1[qid, branch] for qid in paired_ids)) for branch in BRANCHES}),
        scenarios=scenario_rows,
        context_sample=dict(
            question_count=len(sample_ids), pair_count=len(sample),
            branches={branch: dict(
                question_count=len(sample_ids),
                macro_claim_recall=float(macro(context[qid, branch][0] for qid in sample_ids)),
                macro_faithfulness=float(macro(context[qid, branch][1] for qid in sample_ids)))
                for branch in BRANCHES}),
    )
    return summary, paired, scenario_rows


def write_csv(path: Path, fields: tuple[str, ...], rows: Iterable[dict]) -> None:
    with path.open("x", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR, help="Folder containing both public input CSVs")
    parser.add_argument("--output-dir", type=Path, help="Write recalculated tables to a new directory")
    args = parser.parse_args()
    try:
        summary, paired, scenarios = summarize(args.data_dir)
        if args.output_dir:
            args.output_dir.mkdir(parents=True)
            write_csv(args.output_dir / "paired_comparison_196.csv", PAIRED_FIELDS, paired)
            write_csv(args.output_dir / "scenario_summary.csv", SCENARIO_FIELDS, scenarios)
            with (args.output_dir / "evaluation_summary.json").open("x", encoding="utf-8", newline="\n") as handle:
                json.dump(summary, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
        print(json.dumps(summary, ensure_ascii=True, indent=2))
    except (OSError, ValueError, ZeroDivisionError) as exc:
        parser.exit(1, f"Evaluation check failed: {exc}\n")


if __name__ == "__main__":
    main()
