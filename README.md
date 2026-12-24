# Password Strength Analyzer

A Python-based cybersecurity demonstration that assesses password quality with an explainable scoring model, detects predictable patterns, and generates cryptographically secure random passwords. It includes a browser dashboard and a terminal interface backed by the same Python engine.

## Features

- Real-time password assessment with **Python-powered** scoring, length, character categories and uniqueness analysis.
- Idealized alphabet entropy estimate, with a transparent score breakdown.
- Case-insensitive lookup against an included illustrative common-password blocklist.
- Detection of recurring characters, repeating blocks, keyboard and numeric sequences, and common password variants.
- Four verdicts: Weak, Moderate, Strong and Very strong.
- Actionable recommendations based on the detected weaknesses.
- Random password generator using Python's cryptographic `secrets` module, with adjustable length and character groups.
- Responsive dashboard, visibility toggle, copy button and a command-line interface with hidden password input.
- No third-party dependencies, analytics, external API calls, database or intentional persistent password storage.
- Automated Python unit and local HTTP API tests; GitHub Actions workflow included.

## Quick start

**Requirements:** Python 3.10 or newer, and a modern browser. No pip packages are necessary.

### Windows

1. Download or clone this repository and extract it if downloaded as a ZIP.
2. Open the extracted project folder.
3. Double-click `start-windows.bat` to start the dashboard and open your browser.

Alternatively, open PowerShell in the project folder and run:

```powershell
py -3 app.py --open
```

### macOS / Linux

```bash
python3 app.py --open
```

The dashboard runs at **http://127.0.0.1:8000/**. Press Ctrl+C in the terminal to stop the server. If port 8000 is unavailable, use `python app.py --port 8001 --open` (or the appropriate Python command for your system).

### Terminal mode

```bash
python cli.py
python cli.py --generate 24
```

The first command prompts for a sample password without displaying typed characters; the second creates and displays a 24-character random password. Use `py -3` on Windows or `python3` on macOS/Linux if `python` is unavailable.

## Demo examples

| Sample password (public test data; never use these as real passwords) | Score | Verdict |
| --- | ---: | --- |
| `admin` | 0/100 | Weak |
| `pass1234` | 0/100 | Weak |
| `T0day-demo!` | 59/100 | Moderate |
| `g8V$rx#5D!2mPw^7nQz@` | 100/100 | Very strong |

The samples are intentionally published and are not suitable passwords. A 100/100 heuristic score does not guarantee security.

## How the analysis works

The Python engine validates the input, checks its character categories and local blocklist, estimates its idealized entropy, computes a score and returns structured findings and recommendations.

### Entropy

For an inferred alphabet of size *N* and password length *L*, the estimate is:

```text
H = L × log₂(N) bits
```

The ASCII pool adds 26 lowercase letters, 26 uppercase letters, 10 digits and 32 punctuation characters when those groups are observed; a space adds 1. For non-ASCII input the engine counts observed non-ASCII code points as an illustrative addition because the actual sampling alphabet is unknown. The estimate assumes independently and uniformly sampled characters. Human-chosen passwords generally do not satisfy this assumption. A large entropy estimate alone does not establish guessing resistance.

### Explainable scoring

| Component | Maximum |
| --- | ---: |
| Length: 2 points per character, up to 20 characters | 40 |
| Complexity: 10 points for each observed character group (lowercase, uppercase, decimal digit, symbol) | 40 |
| Entropy: one point per four idealized bits, rounded down | 20 |
| **Base score** | **100** |

The engine applies short-length caps, pattern deductions and caps. A password on the exact local common-password blocklist receives **0/100**, regardless of the initial score.

| Final score | Verdict |
| --- | --- |
| 0–39 | Weak |
| 40–59 | Moderate |
| 60–79 | Strong |
| 80–100 | Very strong |

Empty input has a separate “Not analyzed” state. The scoring rubric is transparent but illustrative, not an industry certification or a calibrated attack model.

### Secure generation

The generator uses `secrets.choice()` to sample from the selected character alphabet. It rejects and redraws strings missing a selected category, rather than relying on predictable pseudorandom generation. It supports lengths of 16–128 characters.

## Architecture

```text
Browser dashboard ── local JSON POST ──> Python HTTP server
                                             │
Terminal interface ──────────────────────────┤
                                             ▼
                                Python analysis engine
                                    │             │
                               Local blocklist   secrets
```

```text
Password-Strength-Analyzer/
├── app.py                         # Local Python server
├── cli.py                         # Terminal interface
├── password_analyzer/
│   ├── __init__.py
│   └── core.py                    # Analysis and generation engine
├── data/
│   └── common_passwords.txt       # Illustrative blocklist
├── web/
│   ├── index.html
│   ├── style.css
│   └── app.js                     # Presentation only; calls Python
├── tests/
│   ├── test_core.py
│   └── test_api.py
├── .github/workflows/tests.yml
├── .gitignore
├── requirements.txt
├── start-windows.bat
└── README.md
```

## Run automated tests

From the project root:

```bash
python -m unittest discover -s tests -v
```

The tests cover scoring thresholds, the entropy formula, common passwords, weak patterns, Unicode input, length limits, generation options, local API requests and request validation. The GitHub Actions workflow runs these tests on Python 3.10, 3.11 and 3.12 after a push or pull request.

## Privacy and limitations

- Use **sample passwords**, not credentials for real accounts, when demonstrating this project.
- The dashboard runs on the loopback address only. Passwords are sent via JSON POST to the Python process on the same computer, not to a third-party service. Requests are not intentionally logged or cached. Inputs may still temporarily exist in browser and process memory, and the clipboard is outside the application's control.
- The local blocklist is intentionally small. There is no live breached-password lookup or cross-account reuse verification. Character uniqueness is not the same thing as password uniqueness across accounts.
- The optional password history database is deliberately omitted to avoid creating a credential store.
- The strength model cannot identify every dictionary word, language, substitution or human-created pattern. No crack-time guarantee is provided.
- Python's development HTTP server is deliberately local-only. This repository is not a production authentication system, and GitHub Pages cannot execute its Python backend.

## Tutorial reference

Inspired by the supplied Python cybersecurity tutorial: [Password strength checker](https://www.youtube.com/watch?v=h3hlku6EhFI).

The implementation follows the tutorial transcript's length, entropy, rule-based character scoring, common-password lookup and 40/60/80 score boundaries. It is an independent implementation, not a copy of the tutorial's source code. The transcript mentions an entropy value of about 49 for `pass1234`; under the stated lowercase-plus-digit alphabet formula, the result is about 41.36 bits (8 × log₂(36)). The project uses the mathematical formula consistently. Additional checks and score weights are explicitly defined above.
