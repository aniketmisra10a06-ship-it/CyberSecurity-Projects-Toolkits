# 09 · Social Engineering Awareness Toolkit

An interactive CLI quiz that trains you to recognize social engineering
tactics — phishing, pretexting, baiting, tailgating, vishing, and
authority/urgency pressure — through realistic scenarios with explanations.

> This is a **defensive, awareness-focused** project: it contains no code for
> actually carrying out social engineering against anyone. It teaches
> recognition, not execution.

## What this project is about

Social engineering is the manipulation of people (rather than systems) into
divulging information or taking actions that compromise security. Because it
targets human psychology, the best defense is recognition: knowing the
common patterns attackers rely on (urgency, authority, fear, curiosity, trust)
so you can pause and verify before acting.

This project covers:
- **Phishing/vishing**: fraudulent emails/calls impersonating a trusted party
- **Pretexting**: inventing a plausible scenario/identity to extract
  information or access
- **Baiting**: using curiosity (a "found" USB drive, a tempting download) as
  the hook
- **Tailgating**: following an authorized person into a restricted area
  without your own credentials
- **Authority & urgency pressure**: the two psychological levers almost every
  scenario above exploits

## How it works

`src/quiz.py` loads scenarios from `data/scenarios.json`, shuffles them,
and asks you to judge whether each one is suspicious. After each answer it
reveals the correct judgment, the specific tactic at play, and an explanation
of *why* — so you build pattern recognition, not just memorize answers.

## Setup

```bash
python3 --version   # 3.9+, standard library only, no pip install needed
```

## Usage

```bash
python3 src/quiz.py
```

Example interaction:
```
Scenario 1/10:
  An email claims to be from IT, says your password 'expires in 1 hour'...
Is this suspicious? [y/n]: y
✅ Correct!
Why: Artificial time pressure pushes you to act before thinking...
Tactic: Urgency + credential phishing
```

## Project structure

```
09-social-engineering-awareness/
├── src/quiz.py
├── data/scenarios.json
├── README.md
├── SECURITY.md
├── LICENSE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── .gitignore
```

## Learning extensions

- Add a scoring/leaderboard mode for team training sessions
- Add new scenario categories (e.g., smishing/SMS phishing, deepfake voice calls)
- Turn `data/scenarios.json` into a web-based training module (Flask + this
  same data file)
- Pair with project **11 · Email Phishing Awareness Simulation** for a
  hands-on complement to this quiz

## License
MIT — see `LICENSE`.
