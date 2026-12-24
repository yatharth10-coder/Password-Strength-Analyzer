"""Terminal version of the tutorial-inspired Python password checker."""
import argparse
from getpass import getpass
from password_analyzer import analyze_password, generate_password


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze a sample password or generate a random one.")
    parser.add_argument("--generate", type=int, metavar="LENGTH", help="Generate a random password (16–128 characters).")
    options = parser.parse_args()
    try:
        if options.generate is not None:
            password = generate_password(options.generate)
            print("Generated password (visible in terminal):", password)
        else:
            password = getpass("Enter a sample password (input hidden): ")
        result = analyze_password(password)
        print("\nPASSWORD STRENGTH ANALYZER")
        print(f"Score: {result.score}/100 | Verdict: {result.verdict}")
        print(f"Length: {result.length} | Entropy: {result.entropy_bits:.2f} bits (idealized)")
        print(f"Unique characters: {result.unique_characters} ({result.unique_ratio:.0%})")
        print("\nSecurity checks:")
        for check in result.checks:
            print(f"  [{'PASS' if check.passed else 'CHECK'}] {check.name} — {check.detail}")
        print("\nFindings:")
        for finding in result.findings:
            print(f"  - {finding.name}: {finding.detail}")
        if not result.findings:
            print("  No obvious pattern detected by these checks.")
        print("\nRecommendations:")
        for tip in result.recommendations:
            print(f"  - {tip}")
        print("\n" + result.entropy_note)
    except ValueError as exc:
        parser.exit(2, f"Error: {exc}\n")
    except (KeyboardInterrupt, EOFError):
        parser.exit(1, "\nCancelled.\n")


if __name__ == "__main__":
    main()
