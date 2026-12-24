# Password Strength Analyzer

**An explainable, Python-powered password security assessment and generation tool.**

Password Strength Analyzer is an educational cybersecurity project that evaluates fictional password samples using length, character complexity, character diversity, estimated entropy, common-password lookup, and predictable-pattern detection. It provides a transparent 0–100 strength score, targeted security recommendations, and cryptographically secure random sample generation.

The project includes a **local HTML/CSS/JavaScript dashboard**, a **live Streamlit deployment that reuses the original dashboard**, and a command-line interface. All three use the same Python analysis engine.

## Live demonstration

**[Open Password Strength Analyzer](https://password-strengthanalyzer.streamlit.app/)**

[Source repository](https://github.com/yatharth10-coder/Password-Strength-Analyzer) · [Automated test runs](https://github.com/yatharth10-coder/Password-Strength-Analyzer/actions)

> **Privacy notice:** The live app sends input to a hosted Python server. Use fictional samples only; do not enter real credentials or use the public demo's generated strings as real passwords. For an offline demonstration, run the local version.

## Dashboard screenshots

The screenshots below show the original local dashboard. The live deployment reuses its HTML, CSS, metrics, score display, generator, and security checks.

![Local Password Strength Analyzer dashboard — view 1](screenshots/Screenshot%202026-12-24%20122854.png)

![Local Password Strength Analyzer dashboard — view 2](screenshots/Screenshot%202026-12-24%20122914.png)

## Key features

| Feature | Description |
| --- | --- |
| Explainable strength assessment | Calculates a 0–100 heuristic score with Weak, Moderate, Strong and Very strong verdicts. |
| Password length analysis | Checks the length of the input against a 15-character educational recommendation. |
| Complexity analysis | Identifies lowercase letters, uppercase letters, decimal digits and symbols. |
| Entropy estimation | Estimates idealized entropy from the inferred character alphabet and password length. |
| Character diversity | Measures distinct characters and their proportion of the password. |
| Common-password detection | Checks an illustrative case-insensitive local password blocklist. |
| Predictable-pattern detection | Detects common password fragments, keyboard/alphabet/numeric sequences and repeated character blocks. |
| Security recommendations | Explains detected weaknesses and suggests improvements. |
| Random sample generation | Uses Python's `secrets` module; supports 16–128 characters and selectable character groups. |
| Interactive dashboard | Includes sample scenarios, a strength meter, metric cards, visibility toggle, copy and generation controls. |
| Multiple interfaces | Native local browser dashboard, hosted Streamlit custom component, and Python CLI. |
| Automated testing | Includes 38 Python unit and local HTTP API tests, with a GitHub Actions workflow. |

## Example results

These are public demonstration samples, not actual passwords to use.

| Sample input | Strength score | Verdict |
| --- | ---: | --- |
| `admin` | 0/100 | Weak |
| `pass1234` | 0/100 | Weak |
| `T0day-demo!` | 59/100 | Moderate |
| `g8V$rx#5D!2mPw^7nQz@` | 100/100 | Very strong |

A high score is an educational indicator only, not a guarantee of security.

## Technology stack

| Layer | Technologies |
| --- | --- |
| Analysis engine | Python 3, regular expressions, mathematical entropy estimation |
| Password generation | Python `secrets` module |
| Local dashboard | HTML5, CSS3, vanilla JavaScript |
| Local backend | Python `http.server` and JSON API |
| Live application | Streamlit Community Cloud and bidirectional custom components |
| Testing | Python `unittest`, GitHub Actions |
| Version control | Git and GitHub |

## Architecture

```text
Local web dashboard       Streamlit dashboard       CLI
        │                        │                   │
        ▼                        ▼                   │
  Local Python API       Streamlit component         │
        │                        │                   │
        └────────────────────────┴───────────────────┘
                                 │
                                 ▼
                       Shared Python engine
                       password_analyzer/core.py
                       │          │             │
                       ▼          ▼             ▼
                  Rule-based   Entropy       Secure random
                   scoring     estimate       generation
                       │
                       ▼
                Local common-password
                     blocklist
```

The local dashboard sends JSON POST requests to a Python server bound to the loopback address. The public Streamlit app loads the original HTML/CSS assets and exchanges analysis and generation events with the same Python engine through a custom component. The CLI invokes the engine directly.

## How the score works

### 1. Idealized entropy calculation

For a password of length **L** and an inferred character pool of size **N**, the estimate is:

```text
H = L × log₂(N)
```

For ASCII input, the engine adds 26 possibilities for lowercase letters, 26 for uppercase letters, 10 for digits, 32 for punctuation and one for spaces when their respective groups occur. Observed non-ASCII characters contribute to an illustrative estimate because the true sampling alphabet is unknown.

For example, a fictional password containing eight lowercase letters and digits has an idealized alphabet estimate of:

```text
8 × log₂(36) ≈ 41.36 bits
```

This calculation assumes uniform, independent selection; human-chosen passwords generally do not meet that assumption.

### 2. Rule-based scoring

| Component | Maximum points |
| --- | ---: |
| Length: two points per character, capped at 20 characters | 40 |
| Character complexity: ten points per observed category | 40 |
| Entropy: one point per four estimated bits, rounded down | 20 |
| Base total | 100 |

The final score applies short-length caps and deductions or caps for detected weaknesses. An exact match on the included common-password blocklist receives zero, regardless of the initial score.

### 3. Strength verdicts

| Final score | Classification |
| ---: | --- |
| 0–39 | Weak |
| 40–59 | Moderate |
| 60–79 | Strong |
| 80–100 | Very strong |

Empty input is reported separately as **Not analyzed**.

### 4. Secure random generation

The generator uses `secrets.choice()` to select uniformly from the chosen character alphabet. It rejects strings that omit any selected category and generates another sample. This provides an educational example of using a cryptographically secure random source instead of a general-purpose pseudorandom generator.

## Run locally

**Requirements:** Python 3.10 or newer and a modern browser. The offline browser dashboard and CLI use only the Python standard library. Streamlit is required only for the Streamlit mode.

### Clone the repository

```bash
git clone https://github.com/yatharth10-coder/Password-Strength-Analyzer.git
cd Password-Strength-Analyzer
```

Alternatively, choose **Code → Download ZIP** on GitHub and extract it.

### Option A — Local web dashboard

On Windows, double-click `start-windows.bat`.

Alternatively, run:

```bash
python app.py --open
```

Open **http://127.0.0.1:8000/** if the browser does not open automatically. Try `--port 8001` if port 8000 is occupied. Stop the server with Ctrl+C.

### Option B — Streamlit dashboard

```bash
python -m pip install -r requirements.txt
python -m streamlit run "streamlit_app (1).py"
```

The quoted entry-point filename matches the current deployed repository. If the file is renamed in the future, update both the command and the Streamlit deployment entry point.

### Option C — Command-line interface

```bash
python cli.py
```

To generate a 24-character sample:

```bash
python cli.py --generate 24
```

Use `py -3` on Windows or `python3` on macOS/Linux if your system does not recognize `python`.

## Repository structure

```text
Password-Strength-Analyzer/
├── .github/
│   └── workflows/
│       └── tests.yml
├── .streamlit/
│   └── config.toml
├── data/
│   └── common_passwords.txt
├── password_analyzer/
│   ├── __init__.py
│   └── core.py
├── screenshots/
│   ├── Screenshot 2026-12-24 122854.png
│   └── Screenshot 2026-12-24 122914.png
├── tests/
│   ├── test_api.py
│   └── test_core.py
├── web/
│   ├── app.js
│   ├── index.html
│   └── style.css
├── .gitignore
├── app.py
├── cli.py
├── requirements.txt
├── start-windows.bat
├── streamlit_app (1).py
└── README.md
```

## Testing and validation

Run the automated test suite from the repository root:

```bash
python -m unittest discover -s tests -v
```

The suite contains **38 tests** for entropy calculation, scoring, verdict boundaries, common-password detection, pattern detection, Unicode input, input validation, secure generation settings, local HTTP endpoints, request-size limits and origin/host validation.

| Validation | Result |
| --- | --- |
| Python automated tests | 38 passed locally |
| GitHub Actions | Workflow configured for Python 3.10, 3.11 and 3.12 |
| Revised Streamlit initial mount | Passed locally |
| Local Chromium interaction tests | Passed for analysis examples, show/hide, clearing, generation, copying and mobile overflow check |
| Hosted deployment smoke test | Weak example, very strong example and sample generation verified |

See the [Actions tab](https://github.com/yatharth10-coder/Password-Strength-Analyzer/actions) for the latest CI run status.

## Security and limitations

- The local app runs on the loopback address only. It does not intentionally persist password input or send it to an external service.
- The public Streamlit demo sends fictional input and generation requests to the hosted Python process. Temporary session data may exist in browser and server memory. No password database is implemented.
- The common-password list is small and illustrative. The app does not query a live breached-password database.
- Character diversity is not verification of password uniqueness across accounts.
- Entropy is an idealized estimate, and rule-based scores cannot detect every predictable human-created password or guarantee resistance to guessing.
- This is an educational tool, not a production authentication service or password manager.

## Tutorial reference

The original design is inspired by the [Python cybersecurity password checking tutorial](https://www.youtube.com/watch?v=h3hlku6EhFI). The implementation extends the supplied tutorial transcript's length, entropy, rule-based scoring, and common-password checking concepts with an independent Python engine, pattern checks, generation, multiple interfaces, and automated tests.

## Author

**Yatharth Ganeshe**  
Bachelor of Computer Applications, Amity University Mumbai

[GitHub profile](https://github.com/yatharth10-coder)
