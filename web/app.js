"use strict";
const $ = id => document.getElementById(id);
let analysisVersion = 0;
let analysisTimer;
let generatedPassword = "";
let generatorVersion = 0;
const groups = ["lowercase", "uppercase", "digits", "symbols"];

async function post(path, data) {
  const response = await fetch(path, {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    cache: "no-store",
    body: JSON.stringify(data),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "Request failed.");
  return result;
}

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

function scheduleAnalysis(immediate = false) {
  clearTimeout(analysisTimer);
  const version = ++analysisVersion;
  const password = $("password").value;
  $("analysis-error").hidden = true;
  const run = async () => {
    try {
      const result = await post("/api/analyze", {password});
      if (version === analysisVersion) render(result);
    } catch (error) {
      if (version === analysisVersion) {
        $("analysis-error").textContent = "Analysis unavailable: " + error.message;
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
    }
  };
  if (immediate) run();
  else analysisTimer = setTimeout(run, 180);
}

$("password").addEventListener("input", () => scheduleAnalysis());
$("toggle").addEventListener("click", () => {
  const visible = $("password").type === "password";
  $("password").type = visible ? "text" : "password";
  $("toggle").textContent = visible ? "Hide" : "Show";
  $("toggle").setAttribute("aria-pressed", String(visible));
});
$("clear").addEventListener("click", () => {
  $("password").value = "";
  $("password").type = "password";
  $("toggle").textContent = "Show";
  $("toggle").setAttribute("aria-pressed", "false");
  scheduleAnalysis(true);
  $("password").focus();
});
document.querySelectorAll("[data-example]").forEach(button => {
  button.addEventListener("click", () => {
    $("password").value = button.dataset.example;
    scheduleAnalysis(true);
  });
});
$("generator-length").addEventListener("input", () => {
  $("length-output").textContent = $("generator-length").value;
});
$("generate").addEventListener("click", async () => {
  const version = ++generatorVersion;
  $("generate").disabled = true;
  $("generator-status").textContent = "Generating…";
  generatedPassword = "";
  $("generated").value = "";
  $("copy").disabled = true;
  $("use").disabled = true;
  try {
    const options = {length: Number($("generator-length").value)};
    for (const group of groups) options[group] = $(group).checked;
    const result = await post("/api/generate", options);
    if (version !== generatorVersion) return;
    generatedPassword = result.password;
    $("generated").value = generatedPassword;
    $("copy").disabled = false;
    $("use").disabled = false;
    $("generator-status").textContent = "Generated locally. Use Analyze password to check its score.";
  } catch (error) {
    $("generator-status").textContent = error.message;
  } finally {
    $("generate").disabled = false;
  }
});
$("copy").addEventListener("click", async () => {
  if (!generatedPassword) return;
  try {
    await navigator.clipboard.writeText(generatedPassword);
    $("generator-status").textContent = "Copied. Clear your clipboard when finished.";
  } catch {
    $("generated").focus();
    $("generated").select();
    $("generator-status").textContent = "Select and copy the generated password manually.";
  }
});
$("use").addEventListener("click", () => {
  $("password").value = generatedPassword;
  scheduleAnalysis(true);
  $("password").focus();
});
scheduleAnalysis(true);
