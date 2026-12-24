"""Public educational demo. Local browser and CLI versions remain unchanged."""

import streamlit as st

from password_analyzer import analyze_password, generate_password

st.set_page_config(page_title="Password Strength Analyzer", page_icon="🔐", layout="wide")


def load_sample(value: str) -> None:
    st.session_state["sample_password"] = value


def clear_generated() -> None:
    st.session_state["generated_example"] = ""


st.session_state.setdefault("sample_password", "")
st.session_state.setdefault("generated_example", "")

st.title("Password Strength Analyzer")
st.caption("Explainable password assessment · Python security engine")
st.warning(
    "Public demo — use sample passwords only. Input and generated examples are "
    "processed on the hosted Streamlit server. Never enter real account credentials "
    "or use demo-generated strings as real passwords."
)

analysis_column, generator_column = st.columns([1.45, 1], gap="large")

with analysis_column:
    with st.container(border=True):
        st.subheader("Password analysis")
        st.caption("Try a publicly known example, or enter your own fictional sample.")
        examples = st.columns(4)
        examples[0].button("Weak", on_click=load_sample, args=("admin",), use_container_width=True)
        examples[1].button("Moderate", on_click=load_sample, args=("T0day-demo!",), use_container_width=True)
        examples[2].button("Very strong", on_click=load_sample,
                           args=("g8V$rx#5D!2mPw^7nQz@",), use_container_width=True)
        examples[3].button("Clear", on_click=load_sample, args=("",), use_container_width=True)

        sample = st.text_input(
            "Sample password",
            key="sample_password",
            type="password",
            max_chars=512,
            autocomplete="off",
            placeholder="Enter a fictional password",
            help="Press Enter or click outside the field to refresh the analysis.",
        )

        try:
            result = analyze_password(sample)
        except ValueError as exc:
            st.error(str(exc))
            result = None

        if result is not None:
            verdict_style = {
                "Weak": "error",
                "Moderate": "warning",
                "Strong": "info",
                "Very strong": "success",
                "Not analyzed": "info",
            }
            getattr(st, verdict_style[result.verdict])(
                f"**{result.verdict} · {result.score}/100**"
            )
            st.progress(result.score)
            st.caption("Weak: 0–39 · Moderate: 40–59 · Strong: 60–79 · Very strong: 80–100")

            metrics = st.columns(4)
            metrics[0].metric("Length", result.length)
            metrics[1].metric("Entropy (bits)", f"{result.entropy_bits:.2f}")
            metrics[2].metric("Unique characters", result.unique_characters)
            metrics[3].metric("Alphabet size", result.pool_size)
            st.caption(f"Character diversity: {result.unique_ratio:.0%}. Entropy is idealized, not actual guessing resistance.")

            with st.expander("Explainable score breakdown"):
                points = result.score_breakdown
                st.write(f"Length: **{points['length']} / 40**")
                st.write(f"Complexity: **{points['complexity']} / 40**")
                st.write(f"Entropy: **{points['entropy']} / 20**")
                st.write(f"Deductions and caps: **−{points['deductions']}**")
                st.caption(result.entropy_note)

with generator_column:
    with st.container(border=True):
        st.subheader("Secure generator")
        st.caption("Cryptographically secure random generation using Python's secrets module.")
        with st.form("generation_options"):
            length = st.slider("Password length", min_value=16, max_value=128, value=24)
            left, right = st.columns(2)
            lowercase = left.checkbox("Lowercase", value=True)
            uppercase = right.checkbox("Uppercase", value=True)
            digits = left.checkbox("Numbers", value=True)
            symbols = right.checkbox("Symbols", value=True)
            generate = st.form_submit_button("Generate sample", type="primary", use_container_width=True)

        if generate:
            try:
                st.session_state["generated_example"] = generate_password(
                    length, lowercase=lowercase, uppercase=uppercase, digits=digits, symbols=symbols
                )
            except ValueError as exc:
                clear_generated()
                st.error(str(exc))

        generated = st.session_state["generated_example"]
        if generated:
            st.code(generated, language="text", wrap_lines=True)
            st.caption(f"{len(generated)} characters · Demonstration output only")
            actions = st.columns(2)
            actions[0].button("Analyze generated", on_click=load_sample, args=(generated,), use_container_width=True)
            actions[1].button("Clear generated", on_click=clear_generated, use_container_width=True)
        else:
            st.info("Your generated sample will appear here.")

checks_column, findings_column = st.columns([1.45, 1], gap="large")
if result is not None:
    with checks_column:
        with st.container(border=True):
            st.subheader("Security checks")
            if not sample:
                st.caption("Enter a sample to start the assessment.")
            else:
                passed = sum(check.passed for check in result.checks)
                st.caption(f"{passed} of {len(result.checks)} checks passed")
                for check in result.checks:
                    marker = "✅" if check.passed else "⚠️"
                    st.write(f"{marker} **{check.name}** — {check.detail}")

    with findings_column:
        with st.container(border=True):
            st.subheader("Findings & recommendations")
            if not sample:
                st.info("No sample has been analyzed.")
            elif result.findings:
                for finding in result.findings:
                    st.warning(f"**{finding.name}** — {finding.detail}")
            else:
                st.success("No obvious predictable pattern detected by these checks.")
            for tip in result.recommendations:
                st.write(f"• {tip}")

st.divider()
st.caption(
    "Educational heuristic · Small illustrative common-password blocklist · "
    "No live breach lookup · No intentional persistent password storage · "
    "Use the local app for the offline demonstration."
)
