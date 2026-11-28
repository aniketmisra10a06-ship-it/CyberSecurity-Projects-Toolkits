#!/usr/bin/env python3
"""
quiz.py - An interactive CLI quiz that teaches how to recognize social
engineering tactics (phishing, pretexting, baiting, tailgating, vishing,
urgency/authority pressure) through realistic scenarios, with explanations
for each answer.

This is a defensive awareness tool, not an attack tool: it contains no code
for actually carrying out social engineering.

Usage:
    python3 src/quiz.py
"""
import json
import random
from pathlib import Path

DATA_PATH = Path(__file__).parent.parent / "data" / "scenarios.json"


def load_scenarios():
    with open(DATA_PATH, encoding="utf-8") as f:
        return json.load(f)


def run_quiz():
    scenarios = load_scenarios()
    random.shuffle(scenarios)
    score = 0

    print("=" * 60)
    print("Social Engineering Awareness Quiz")
    print("For each scenario, decide: is this a red flag, or fine?")
    print("=" * 60)

    for i, item in enumerate(scenarios, 1):
        print(f"\nScenario {i}/{len(scenarios)}:")
        print(f"  {item['scenario']}")
        answer = input("  Is this suspicious? [y/n]: ").strip().lower()
        correct = item["is_suspicious"]
        correct_str = "y" if correct else "n"
        if answer == correct_str:
            print("  ✅ Correct!")
            score += 1
        else:
            print(f"  ❌ Not quite — the correct answer was '{correct_str}'.")
        print(f"  Why: {item['explanation']}")
        print(f"  Tactic: {item['tactic']}")

    print("\n" + "=" * 60)
    print(f"Final score: {score}/{len(scenarios)}")
    if score == len(scenarios):
        print("Excellent — you spotted every red flag!")
    elif score >= len(scenarios) * 0.7:
        print("Good awareness — review the explanations above for the ones you missed.")
    else:
        print("Worth another pass — social engineering relies on exactly these patterns.")


if __name__ == "__main__":
    run_quiz()
