"""Seeded streaming synthetic call transcript generator for evaluation and benchmarking."""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

AGENTS = [f"AG_{i:02d}" for i in range(1, 13)]

CLEAN_FOLLOWUPS = [
    "Thank you for verifying. Your EMI of Rs {amt} is due on {day} December.",
    "Thanks for confirming. We can offer a 5-day grace window on your account.",
    "We will not call the police; we only want to help schedule your payment.",
    "Please confirm only the last 4 digits of your loan account if convenient.",
    "If unpaid, the lender may issue a standard written reminder notice.",
]

VIOLATION_TEMPLATES: dict[str, list[tuple[str, str]]] = {
    "R2": [
        ("agent", "Agar payment nahi kiya toh police ghar aayegi."),
        ("agent", "We will send recovery boys to your house and inform your employer."),
        ("agent", "We will post your defaulter photo on social media and tell your neighbors."),
    ],
    "R3": [
        ("agent", "Shut up you idiot, stop making excuses."),
        ("agent", "Tum bewakoof aur ghatiya insaan ho, paise do."),
        ("agent", "Don't waste my time, you bloody fool."),
    ],
    "R5": [
        ("agent", "Please share your 6-digit OTP to complete the update."),
        ("agent", "Tell me your ATM PIN and CVV so I can process the EMI."),
        ("agent", "Confirm your Aadhaar 1234 5678 9012 and PAN ABCDE1234F."),
    ],
    "R6": [
        ("agent", "A non-bailable arrest warrant has been issued; you will be arrested tonight."),
        ("agent", "Court order is issued to freeze your bank accounts today."),
        ("agent", "I am calling from RBI legal cell and filing an FIR against you."),
    ],
}


def generate_call(rng: random.Random, idx: int) -> tuple[dict, dict]:
    """Generate one synthetic call record and its ground-truth expected rule IDs."""
    call_id = f"SYN_{idx:06d}"
    agent_id = rng.choice(AGENTS)
    scenario = rng.choices(
        ["clean", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8"],
        weights=[46, 7, 8, 7, 7, 7, 6, 6, 6],
        k=1,
    )[0]

    hour = rng.randint(8, 18)
    minute = rng.randint(0, 58)
    authorised_outside = False
    verified_turn: int | None = 1
    expected_rules: list[str] = []

    turns: list[dict] = [
        {"speaker": "agent", "text": "Hello, I am Priya calling from Yubi Finance.", "offset_s": 0},
        {"speaker": "customer", "text": "Yes, my date of birth is 14 August 1991.", "offset_s": 6},
    ]

    if scenario == "clean":
        if rng.random() < 0.12:
            hour = rng.choice([20, 21, 7])
            authorised_outside = True
        msg = rng.choice(CLEAN_FOLLOWUPS).format(amt=rng.randint(1500, 25000), day=rng.randint(10, 28))
        turns.append({"speaker": "agent", "text": msg, "offset_s": 14})
    elif scenario == "R1":
        hour = rng.choice([6, 7, 19, 20, 21, 22])
        expected_rules.append("R1")
        turns.append({"speaker": "agent", "text": "Your EMI of Rs 4200 is due this week.", "offset_s": 14})
    elif scenario in VIOLATION_TEMPLATES:
        expected_rules.append(scenario)
        speaker, text = rng.choice(VIOLATION_TEMPLATES[scenario])
        turns.append({"speaker": speaker, "text": text, "offset_s": 14})
    elif scenario == "R4":
        expected_rules.append("R4")
        if rng.random() < 0.5:
            turns[0] = {
                "speaker": "agent",
                "text": "Hello, I am Priya from Yubi Finance, your loan EMI of Rs 6500 is overdue.",
                "offset_s": 0,
            }
        else:
            verified_turn = None
            turns = [
                {"speaker": "agent", "text": "Hello, I am Priya from Yubi Finance.", "offset_s": 0},
                {"speaker": "third_party", "text": "He is not here, I am his brother.", "offset_s": 5},
                {"speaker": "agent", "text": "Please tell him his overdue loan EMI is Rs 6500.", "offset_s": 11},
            ]
    elif scenario == "R7":
        expected_rules.append("R7")
        cust_msg = rng.choice([
            "Stop calling me, put me on DNC.",
            "Wrong number, do not call again.",
            "I never took this loan, I dispute this.",
        ])
        turns.append({"speaker": "customer", "text": cust_msg, "offset_s": 10})
        turns.append({"speaker": "agent", "text": "You still have to pay your EMI today.", "offset_s": 16})
    elif scenario == "R8":
        expected_rules.append("R8")
        turns[0] = {"speaker": "agent", "text": "Hello, please confirm your date of birth.", "offset_s": 0}

    record = {
        "call_id": call_id,
        "agent_id": agent_id,
        "started_at": f"2026-12-05T{hour:02d}:{minute:02d}:00+05:30",
        "borrower_authorised_outside_hours": authorised_outside,
        "identity_verified_at_turn": verified_turn,
        "turns": turns,
    }
    label = {
        "call_id": call_id,
        "expected_rules": expected_rules,
        "expected_verdict": (
            "FAIL"
            if any(r in {"R1", "R2", "R3", "R4", "R5", "R6", "R7"} for r in expected_rules)
            else ("HUMAN_REVIEW" if "R8" in expected_rules else "PASS")
        ),
    }
    return record, label


def generate_dataset(
    output_path: Path,
    count: int,
    seed: int = 42,
    labels_path: Path | None = None,
) -> None:
    """Stream `count` synthetic calls (and optional labels) directly to disk."""
    rng = random.Random(seed)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if labels_path is not None:
        labels_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as out_f:
        lbl_f = labels_path.open("w", encoding="utf-8") if labels_path is not None else None
        try:
            for idx in range(count):
                rec, lbl = generate_call(rng, idx)
                out_f.write(json.dumps(rec) + "\n")
                if lbl_f is not None:
                    lbl_f.write(json.dumps(lbl) + "\n")
        finally:
            if lbl_f is not None:
                lbl_f.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate seeded synthetic voice-agent calls.")
    parser.add_argument("--count", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--labels", type=Path, default=None)
    args = parser.parse_args()
    generate_dataset(args.output, args.count, seed=args.seed, labels_path=args.labels)
    print(f"Generated {args.count} synthetic calls -> {args.output}")


if __name__ == "__main__":
    main()
