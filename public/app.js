const analyzeBtn = document.querySelector("#analyzeBtn");
const exampleBtn = document.querySelector("#exampleBtn");
const contentInput = document.querySelector("#content");
const statusEl = document.querySelector("#status");
const verdictChip = document.querySelector("#verdictChip");
const riskScoreEl = document.querySelector("#riskScore");
const attackTypeEl = document.querySelector("#attackType");
const confidenceEl = document.querySelector("#confidence");
const summaryEl = document.querySelector("#summary");
const evidenceList = document.querySelector("#evidenceList");
const actionsList = document.querySelector("#actionsList");
const exposureList = document.querySelector("#exposureList");
const languageList = document.querySelector("#languageList");
const guidanceEl = document.querySelector("#guidance");
const apiNoteEl = document.querySelector("#apiNote");

const sampleInput = `Dear customer, your SBI KYC has expired today. Your account will be blocked in 2 hours unless you verify immediately at https://sbi-secure-update-help.in/verify. Do not share this with anyone. After opening the link, enter your mobile number, debit card, and OTP to avoid suspension.`;

const fallbackHeadings = new Set([
  "Risk Snapshot",
  "What To Do Right Now",
  "What Not To Do",
  "If Money Or Credentials Were Shared",
  "Shareable Warning"
]);

function setStatus(message) {
  statusEl.textContent = message;
}

function setApiNote(message, tone = "info") {
  apiNoteEl.textContent = message;
  apiNoteEl.dataset.tone = tone;
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function setList(element, items, formatter = (item) => escapeHtml(item)) {
  const values = Array.isArray(items) && items.length ? items : ["No data returned."];
  element.innerHTML = values.map((item) => `<li>${formatter(item)}</li>`).join("");
}

function verdictMeta(verdict) {
  switch (verdict) {
    case "likely_safe":
      return { label: "Likely Safe", className: "safe" };
    case "needs_caution":
      return { label: "Needs Caution", className: "warn" };
    case "likely_scam":
      return { label: "Likely Scam", className: "danger" };
    case "critical_risk":
      return { label: "Critical Risk", className: "danger" };
    default:
      return { label: "No analysis yet", className: "neutral" };
  }
}

function renderGuidance(markdown) {
  const lines = String(markdown || "")
    .split("\n")
    .map((line) => line.trimEnd());

  let html = "";
  let inList = false;

  for (const line of lines) {
    const trimmed = line.trim();

    if (!trimmed) {
      if (inList) {
        html += "</ul>";
        inList = false;
      }
      continue;
    }

    if (trimmed.startsWith("# ")) {
      if (inList) {
        html += "</ul>";
        inList = false;
      }
      html += `<h1>${escapeHtml(trimmed.slice(2))}</h1>`;
      continue;
    }

    if (trimmed.startsWith("## ")) {
      if (inList) {
        html += "</ul>";
        inList = false;
      }
      html += `<h2>${escapeHtml(trimmed.slice(3))}</h2>`;
      continue;
    }

    if (trimmed.startsWith("### ")) {
      if (inList) {
        html += "</ul>";
        inList = false;
      }
      html += `<h3>${escapeHtml(trimmed.slice(4))}</h3>`;
      continue;
    }

    if (fallbackHeadings.has(trimmed)) {
      if (inList) {
        html += "</ul>";
        inList = false;
      }
      html += `<h3>${escapeHtml(trimmed)}</h3>`;
      continue;
    }

    if (trimmed.startsWith("- ")) {
      if (!inList) {
        html += "<ul>";
        inList = true;
      }
      html += `<li>${escapeHtml(trimmed.slice(2))}</li>`;
      continue;
    }

    if (inList) {
      html += "</ul>";
      inList = false;
    }

    html += `<p>${escapeHtml(trimmed)}</p>`;
  }

  if (inList) {
    html += "</ul>";
  }

  guidanceEl.innerHTML = html || "<p>No guidance returned.</p>";
}

function renderResults(payload) {
  const { analysis, guidance } = payload;
  const verdict = verdictMeta(analysis.verdict);

  verdictChip.textContent = verdict.label;
  verdictChip.className = `verdict-chip ${verdict.className}`;
  riskScoreEl.textContent = `${analysis.riskScore}/100`;
  attackTypeEl.textContent = analysis.attackType;
  confidenceEl.textContent = `${analysis.confidence}%`;
  summaryEl.textContent = analysis.summary;

  setList(
    evidenceList,
    analysis.evidence,
    (item) => `<strong>${escapeHtml(item.severity.toUpperCase())}</strong> - ${escapeHtml(item.signal)}<br>${escapeHtml(item.whyItMatters)}`
  );
  setList(actionsList, analysis.immediateActions);
  setList(exposureList, analysis.dataExposure);
  setList(languageList, analysis.languageSignals);
  renderGuidance(guidance);
}

async function loadHealth() {
  try {
    const response = await fetch("/api/health");
    const payload = await response.json();

    if (payload.hasApiKey) {
      setApiNote(`ASI_ONE_API_KEY detected. Model: ${payload.model}`, "ok");
      return;
    }

    setApiNote("ASI_ONE_API_KEY is missing on the server.", "warn");
  } catch {
    setApiNote("Unable to reach the server health check.", "warn");
  }
}

async function runAnalysis() {
  const content = contentInput.value.trim();

  if (content.length < 20) {
    setStatus("Paste a bit more text so the model has enough context.");
    contentInput.focus();
    return;
  }

  analyzeBtn.disabled = true;
  setStatus("Running structured ASI-1 analysis...");

  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ content })
    });

    const payload = await response.json();

    if (!response.ok) {
      throw new Error(payload.error || "Analysis failed");
    }

    renderResults(payload);
    setStatus("Analysis complete.");
  } catch (error) {
    setStatus(error.message || "Request failed.");
  } finally {
    analyzeBtn.disabled = false;
  }
}

exampleBtn.addEventListener("click", () => {
  contentInput.value = sampleInput;
  setStatus("Example loaded. Run the analysis when ready.");
});

analyzeBtn.addEventListener("click", runAnalysis);
loadHealth();
