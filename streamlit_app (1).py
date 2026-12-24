"""Streamlit deployment of the existing HTML/CSS/JS dashboard.

Run: streamlit run streamlit_app.py
Requires Streamlit 1.51+ for bidirectional custom components v2.
The local app.py, cli.py, Python engine, and web assets remain unchanged.
"""
from pathlib import Path
import streamlit as st

from password_analyzer import analyze_password, generate_password

st.set_page_config(page_title="Password Strength Analyzer", page_icon="🔐", layout="wide")
if not hasattr(st.components, "v2"):
    st.error("Update requirements.txt to streamlit>=1.51,<2 and reboot the app.")
    st.stop()

WEB = Path(__file__).resolve().parent / "web"
KEY = "password_dashboard_component"
DATA_KEY = "password_dashboard_responses"


def initial_data():
    return {
        "analysis": {"id": "initial", "sample": "", "result": analyze_password("").to_dict()},
        "generation": {"id": "initial", "password": ""},
    }


def analysis_response(request):
    if not isinstance(request, dict):
        return {"id": "", "error": "Invalid analysis request."}
    request_id = request.get("id")
    sample = request.get("sample")
    if not isinstance(request_id, str) or len(request_id) > 128:
        return {"id": "", "error": "Invalid analysis request."}
    try:
        result = analyze_password(sample)
    except ValueError as exc:
        return {"id": request_id, "error": str(exc)}
    # Samples are held temporarily in the current Streamlit session to restore the
    # UI on a rerun. No database, file writes, external API calls or logging.
    return {"id": request_id, "sample": sample, "result": result.to_dict()}


def generation_response(request):
    if not isinstance(request, dict):
        return {"id": "", "error": "Invalid generation request."}
    request_id = request.get("id")
    options = request.get("options")
    if not isinstance(request_id, str) or len(request_id) > 128:
        return {"id": "", "error": "Invalid generation request."}
    if not isinstance(options, dict) or set(options) != {"length", "lowercase", "uppercase", "digits", "symbols"}:
        return {"id": request_id, "error": "Invalid generation options."}
    try:
        password = generate_password(**options)
    except (ValueError, TypeError) as exc:
        return {"id": request_id, "error": str(exc)}
    return {"id": request_id, "password": password}


st.session_state.setdefault(DATA_KEY, initial_data())


def on_analysis():
    event = st.session_state[KEY].analysis
    if event is not None:
        st.session_state[DATA_KEY]["analysis"] = analysis_response(event)


def on_generation():
    event = st.session_state[KEY].generation
    if event is not None:
        st.session_state[DATA_KEY]["generation"] = generation_response(event)


# Same trusted repository HTML and CSS as the original local dashboard.
body = (WEB / "index.html").read_text(encoding="utf-8").split("<body>", 1)[1].split("</body>", 1)[0]
body = body.replace("Local Python engine", "Hosted Python engine")
body = body.replace(
    "Local demo only · No password history, remote requests or analytics.",
    "Public demo · Samples are sent to the hosted Python server. Never enter real credentials or use generated samples as real passwords.",
)
body = body.replace("Generate password</button>", "Generate sample</button>")
body = body.replace("Generated password</label>", "Generated sample</label>")
body = body.replace("Your generated password appears here", "Your generated sample appears here")
body = body.replace("No persistent password storage", "No intentional persistent password storage")
html = '<div class="psa-root">' + body + "</div>"
css = (WEB / "style.css").read_text(encoding="utf-8")
# The component is isolated in a shadow root rather than being a complete page.
css = css.replace(":root {", ".psa-root {", 1).replace("body {", ".psa-root {", 1)
css += "\n.psa-root { min-width: 0; width: 100%; }\n"

# Preserve the custom dashboard width and compact top spacing without hiding
# Streamlit's own share/menu controls.
st.markdown(
    """<style>
    [data-testid="stMainBlockContainer"], [data-testid="block-container"] {
        max-width: none; padding: 3.7rem 0 0;
    }
    </style>""",
    unsafe_allow_html=True,
)

JS = r"""
export default function(component) {
  const root = component.parentElement.querySelector(".psa-root");
  if (!root) return;
  const $ = id => root.querySelector("#" + id);
function render(result) {
  $("score").textContent = result.score;
  $("verdict").textContent = result.verdict;
  $("meter").value = result.score;
  $("assessment").dataset.level = result.length ? result.verdict.toLowerCase().replaceAll(" ", "-") : "empty";
  $("length").textContent = result.length;
  $("entropy").textContent = result.entropy_bits.toFixed(2);
  $("unique").textContent = result.unique_characters;
  $("diversity").textContent = Math.round(result.unique_ratio * 100) + "% diversity";
  $("pool").textContent = result.pool_size;
  $("length-points").textContent = result.score_breakdown.length + " / 40";
  $("complexity-points").textContent = result.score_breakdown.complexity + " / 40";
  $("entropy-points").textContent = result.score_breakdown.entropy + " / 20";
  $("deductions").textContent = "−" + result.score_breakdown.deductions;
  $("entropy-note").textContent = result.entropy_note;
  $("check-count").textContent = result.checks.filter(check => check.passed).length + " / " + result.checks.length + " passed";
  $("checks").replaceChildren(...result.checks.map(check => {
    const li = document.createElement("li");
    const icon = document.createElement("span");
    icon.className = "check-icon" + (result.length ? check.passed ? " pass" : " fail" : "");
    icon.textContent = result.length ? check.passed ? "✓" : "!" : "–";
    icon.setAttribute("aria-label", result.length ? check.passed ? "Passed" : "Needs attention" : "Not checked");
    const name = document.createElement("span");
    name.className = "check-name";
    name.textContent = check.name;
    const detail = document.createElement("span");
    detail.className = "check-detail";
    detail.textContent = check.detail;
    li.append(icon, name, detail);
    return li;
  }));
  const findings = result.findings.length ? result.findings : [{
    name: result.length ? "No obvious pattern detected" : "Waiting for input",
    detail: result.length ? "This does not guarantee resistance to password guessing." : "Enter an example to identify potential weaknesses."
  }];
  $("findings").replaceChildren(...findings.map(finding => {
    const div = document.createElement("div");
    div.className = "finding" + (result.findings.length ? "" : " neutral");
    const title = document.createElement("strong");
    title.textContent = finding.name;
    const detail = document.createElement("p");
    detail.textContent = finding.detail;
    div.append(title, detail);
    return div;
  }));
  $("recommendations").replaceChildren(...result.recommendations.map(tip => {
    const li = document.createElement("li");
    li.textContent = tip;
    return li;
  }));
}


  const fresh = !root.__psaState;
  const state = root.__psaState || (root.__psaState = {
    pendingAnalysis: null, pendingGeneration: null, generated: "",
    shownAnalysis: null, shownGeneration: null, timer: null, generationTimer: null, analysisTimeout: null
  });
  state.dispatch = component.setTriggerValue;
  const data = component.data || {};
  const groups = ["lowercase", "uppercase", "digits", "symbols"];
  const newId = () => Date.now().toString(36) + "-" + Math.random().toString(36).slice(2);

  function reportAnalysisError(message) {
    $("analysis-error").textContent = "Analysis unavailable: " + message;
    $("analysis-error").hidden = false;
    $("verdict").textContent = "Analysis unavailable";
    $("score").textContent = "—";
    $("meter").value = 0;
    $("assessment").dataset.level = "empty";
    for (const id of ["length", "entropy", "unique", "pool"]) $(id).textContent = "—";
    $("diversity").textContent = "Not available";
    for (const id of ["length-points", "complexity-points", "entropy-points", "deductions"]) $(id).textContent = "—";
    $("entropy-note").textContent = "";
    $("check-count").textContent = "Not checked";
    for (const id of ["checks", "findings", "recommendations"]) $(id).replaceChildren();
  }

  const a = data.analysis;
  if (a && a.id !== state.shownAnalysis &&
      (state.pendingAnalysis === null || a.id === state.pendingAnalysis)) {
    state.shownAnalysis = a.id;
    state.pendingAnalysis = null;
    clearTimeout(state.analysisTimeout);
    if (a.error) {
      reportAnalysisError(a.error);
    } else if (a.result) {
      if (fresh) $("password").value = a.sample || "";
      $("analysis-error").hidden = true;
      render(a.result);
    }
  }

  const g = data.generation;
  if (g && g.id !== state.shownGeneration &&
      (state.pendingGeneration === null || g.id === state.pendingGeneration)) {
    state.shownGeneration = g.id;
    state.pendingGeneration = null;
    clearTimeout(state.generationTimer);
    $("generate").disabled = false;
    state.generated = g.error ? "" : (g.password || "");
    $("generated").value = state.generated;
    $("copy").disabled = !state.generated;
    $("use").disabled = !state.generated;
    $("generator-status").textContent = g.error || (state.generated
      ? "Generated on the hosted server. For demonstration only." : "");
  }

  function scheduleAnalysis(immediate = false) {
    clearTimeout(state.timer);
    clearTimeout(state.analysisTimeout);
    const id = newId();
    state.pendingAnalysis = id;
    const sample = $("password").value;
    $("analysis-error").hidden = true;
    $("verdict").textContent = "Analyzing…";
    const send = () => {
      state.dispatch("analysis", {id, sample});
      state.analysisTimeout = setTimeout(() => {
        if (state.pendingAnalysis === id) {
          state.pendingAnalysis = null;
          reportAnalysisError("No response received. Try another sample.");
        }
      }, 15000);
    };
    if (immediate) send();
    else state.timer = setTimeout(send, 300);
  }

  $("password").oninput = () => scheduleAnalysis();
  $("toggle").onclick = () => {
    const visible = $("password").type === "password";
    $("password").type = visible ? "text" : "password";
    $("toggle").textContent = visible ? "Hide" : "Show";
    $("toggle").setAttribute("aria-pressed", String(visible));
  };
  $("clear").onclick = () => {
    $("password").value = "";
    $("password").type = "password";
    $("toggle").textContent = "Show";
    $("toggle").setAttribute("aria-pressed", "false");
    scheduleAnalysis(true);
    $("password").focus();
  };
  root.querySelectorAll("[data-example]").forEach(button => {
    button.onclick = () => {
      $("password").value = button.dataset.example;
      scheduleAnalysis(true);
    };
  });
  $("generator-length").oninput = () => {
    $("length-output").textContent = $("generator-length").value;
  };
  $("generate").onclick = () => {
    const id = newId();
    state.pendingGeneration = id;
    clearTimeout(state.generationTimer);
    $("generate").disabled = true;
    $("generator-status").textContent = "Generating…";
    state.generated = "";
    $("generated").value = "";
    $("copy").disabled = true;
    $("use").disabled = true;
    const options = {length: Number($("generator-length").value)};
    for (const group of groups) options[group] = $(group).checked;
    state.dispatch("generation", {id, options});
    state.generationTimer = setTimeout(() => {
      if (state.pendingGeneration === id) {
        state.pendingGeneration = null;
        $("generate").disabled = false;
        $("generator-status").textContent = "No response received. Try again.";
      }
    }, 15000);
  };
  $("copy").onclick = async () => {
    if (!state.generated) return;
    try {
      await navigator.clipboard.writeText(state.generated);
      $("generator-status").textContent = "Copied sample. Clear your clipboard when finished.";
    } catch {
      $("generated").focus();
      $("generated").select();
      $("generator-status").textContent = "Select and copy the sample manually.";
    }
  };
  $("use").onclick = () => {
    if (!state.generated) return;
    $("password").value = state.generated;
    scheduleAnalysis(true);
    $("password").focus();
  };
}
"""

dashboard = st.components.v2.component(
    "original_password_dashboard",
    html=html, css=css, js=JS, isolate_styles=True,
)
dashboard(
    key=KEY, data=st.session_state[DATA_KEY], width="stretch", height="content",
    on_analysis_change=on_analysis, on_generation_change=on_generation,
)
