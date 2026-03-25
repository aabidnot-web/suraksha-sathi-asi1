import { getRuntimeConfig } from "../lib/asi.js";

export default function handler(request, response) {
  if (request.method !== "GET") {
    response.status(405).json({ error: "Method not allowed" });
    return;
  }

  const { asiApiKey, asiModel } = getRuntimeConfig();

  response.status(200).json({
    ok: true,
    hasApiKey: Boolean(asiApiKey),
    model: asiModel
  });
}
