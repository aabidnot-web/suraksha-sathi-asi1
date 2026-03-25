import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const workspaceDir = path.dirname(__dirname);
const envPath = path.join(workspaceDir, ".env");

const scamSchema = {
  type: "object",
  properties: {
    verdict: {
      type: "string",
      enum: ["likely_safe", "needs_caution", "likely_scam", "critical_risk"]
    },
    riskScore: {
      type: "integer",
      minimum: 0,
      maximum: 100
    },
    summary: {
      type: "string"
    },
    attackType: {
      type: "string"
    },
    targetProfile: {
      type: "string"
    },
    languageSignals: {
      type: "array",
      items: {
        type: "string"
      }
    },
    evidence: {
      type: "array",
      items: {
        type: "object",
        properties: {
          signal: { type: "string" },
          severity: { type: "string", enum: ["low", "medium", "high", "critical"] },
          whyItMatters: { type: "string" }
        },
        required: ["signal", "severity", "whyItMatters"],
        additionalProperties: false
      }
    },
    immediateActions: {
      type: "array",
      items: {
        type: "string"
      }
    },
    dataExposure: {
      type: "array",
      items: {
        type: "string"
      }
    },
    confidence: {
      type: "integer",
      minimum: 0,
      maximum: 100
    }
  },
  required: [
    "verdict",
    "riskScore",
    "summary",
    "attackType",
    "targetProfile",
    "languageSignals",
    "evidence",
    "immediateActions",
    "dataExposure",
    "confidence"
  ],
  additionalProperties: false
};

let envLoaded = false;

export function loadEnvFile(filePath = envPath) {
  if (envLoaded || !existsSync(filePath)) {
    envLoaded = true;
    return;
  }

  const envContent = readFileSync(filePath, "utf8");
  for (const rawLine of envContent.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }

    const separatorIndex = line.indexOf("=");
    if (separatorIndex === -1) {
      continue;
    }

    const key = line.slice(0, separatorIndex).trim();
    const value = line.slice(separatorIndex + 1).trim().replace(/^['\"]|['\"]$/g, "");
    if (key && !(key in process.env)) {
      process.env[key] = value;
    }
  }

  envLoaded = true;
}

export function getRuntimeConfig() {
  loadEnvFile();

  return {
    port: Number(process.env.PORT || 3000),
    asiApiKey: process.env.ASI_ONE_API_KEY || "",
    asiModel: process.env.ASI_ONE_MODEL || "asi1"
  };
}

export function normalizeInput(value) {
  return String(value || "").replace(/\r/g, "").trim();
}

export function createUserError(message, statusCode = 400, details = null) {
  const error = new Error(message);
  error.statusCode = statusCode;
  error.details = details;
  return error;
}

function safeJsonParse(rawText) {
  if (!rawText) {
    return {};
  }

  try {
    return JSON.parse(rawText);
  } catch {
    return { rawText };
  }
}

function extractContent(data) {
  return data?.choices?.[0]?.message?.content || "";
}

function clamp(value, minimum, maximum) {
  return Math.min(Math.max(value, minimum), maximum);
}

function severityWeight(severity) {
  switch (severity) {
    case "critical":
      return 24;
    case "high":
      return 16;
    case "medium":
      return 10;
    case "low":
      return 4;
    default:
      return 0;
  }
}

function normalizeVerdict(value) {
  const normalized = String(value || "").trim().toLowerCase();
  if (["likely_safe", "needs_caution", "likely_scam", "critical_risk"].includes(normalized)) {
    return normalized;
  }

  if (normalized.includes("safe")) {
    return "likely_safe";
  }

  if (normalized.includes("caution") || normalized.includes("suspicious")) {
    return "needs_caution";
  }

  if (normalized.includes("critical") || normalized.includes("malicious")) {
    return "critical_risk";
  }

  return "likely_scam";
}

function normalizeList(items) {
  return Array.isArray(items) ? items.filter(Boolean) : [];
}

function normalizeAnalysis(rawAnalysis) {
  const analysis = {
    ...rawAnalysis,
    verdict: normalizeVerdict(rawAnalysis.verdict),
    evidence: normalizeList(rawAnalysis.evidence),
    immediateActions: normalizeList(rawAnalysis.immediateActions),
    dataExposure: normalizeList(rawAnalysis.dataExposure),
    languageSignals: normalizeList(rawAnalysis.languageSignals)
  };

  const evidenceScore = analysis.evidence.reduce(
    (total, item) => total + severityWeight(item?.severity),
    0
  );
  const verdictFloor = {
    likely_safe: 5,
    needs_caution: 35,
    likely_scam: 70,
    critical_risk: 88
  }[analysis.verdict];

  const incomingRiskScore = Number(rawAnalysis.riskScore);
  const incomingConfidence = Number(rawAnalysis.confidence);
  const inferredRiskScore = clamp(Math.max(verdictFloor, evidenceScore), 0, 100);

  analysis.riskScore = Number.isFinite(incomingRiskScore) && incomingRiskScore > 0
    ? clamp(Math.max(incomingRiskScore, verdictFloor), 0, 100)
    : inferredRiskScore;

  analysis.confidence = Number.isFinite(incomingConfidence) && incomingConfidence > 0
    ? clamp(incomingConfidence, 0, 100)
    : clamp(analysis.riskScore - 4, 35, 98);

  if (!analysis.attackType || typeof analysis.attackType !== "string") {
    analysis.attackType = "Suspicious scam pattern";
  }

  if (!analysis.targetProfile || typeof analysis.targetProfile !== "string") {
    analysis.targetProfile = "General internet users";
  }

  if (!analysis.summary || typeof analysis.summary !== "string") {
    analysis.summary = "This message shows multiple scam indicators and should be treated with caution.";
  }

  return analysis;
}

async function callAsiOne(payload) {
  const { asiApiKey, asiModel } = getRuntimeConfig();

  if (!asiApiKey) {
    throw createUserError(
      "Server is missing ASI_ONE_API_KEY. Add it to your environment before running the app.",
      500
    );
  }

  const apiResponse = await fetch("https://api.asi1.ai/v1/chat/completions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${asiApiKey}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      model: asiModel,
      temperature: 0.2,
      ...payload
    })
  });

  const text = await apiResponse.text();
  const data = safeJsonParse(text);

  if (!apiResponse.ok) {
    throw createUserError(
      data?.message || data?.error?.message || "ASI:One request failed",
      apiResponse.status,
      data
    );
  }

  return data;
}

async function analyzeThreat(userInput) {
  const response = await callAsiOne({
    messages: [
      {
        role: "system",
        content:
          "You are a cybersecurity analyst focused on phishing, UPI fraud, OTP scams, fake job offers, KYC fraud, parcel scams, and malicious links affecting Indian users. Return only JSON that matches the schema exactly. Be conservative and explain concrete risk signals from the text itself. Use verdict values from this exact set only: likely_safe, needs_caution, likely_scam, critical_risk. Return realistic riskScore and confidence values from 0 to 100."
      },
      {
        role: "user",
        content: `Analyze this suspicious content. Consider links, urgency, tone, financial coercion, credential theft, impersonation, and social engineering. Input:\n\n${userInput}`
      }
    ],
    response_format: {
      type: "json_schema",
      json_schema: {
        name: "scam_triage",
        strict: true,
        schema: scamSchema
      }
    }
  });

  return normalizeAnalysis(JSON.parse(extractContent(response)));
}

async function generateGuidance(userInput, analysis) {
  const response = await callAsiOne({
    messages: [
      {
        role: "system",
        content:
          "You are a practical safety coach for internet users in India. Provide concise, plain-language advice. Keep the tone calm, specific, and actionable. Avoid legal guarantees or unsupported claims."
      },
      {
        role: "user",
        content: `A user submitted suspicious content for analysis.\n\nOriginal content:\n${userInput}\n\nStructured analysis:\n${JSON.stringify(analysis, null, 2)}\n\nWrite a response with exactly these sections in markdown:\n## Risk Snapshot\n## What To Do Right Now\n## What Not To Do\n## If Money Or Credentials Were Shared\n## Shareable Warning\n\nFormatting rules:\n- Keep each heading exactly as written above.\n- Under the first four headings, use bullet points only.\n- Under Shareable Warning, write exactly 2 sentences as a short paragraph.\n- Keep the advice practical and specific.\n\nThe shareable warning must be suitable for forwarding to friends or family.`
      }
    ]
  });

  return extractContent(response).trim();
}

export async function analyzeContent(content) {
  const normalizedContent = normalizeInput(content);
  if (!normalizedContent || normalizedContent.length < 20) {
    throw createUserError(
      "Please paste at least 20 characters so the model has enough context to analyze.",
      400
    );
  }

  const analysis = await analyzeThreat(normalizedContent);
  const guidance = await generateGuidance(normalizedContent, analysis);
  const { asiModel } = getRuntimeConfig();

  return {
    analysis,
    guidance,
    metadata: {
      model: asiModel,
      timestamp: new Date().toISOString()
    }
  };
}
