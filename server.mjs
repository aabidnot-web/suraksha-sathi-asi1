import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { analyzeContent, createUserError, getRuntimeConfig } from "./lib/asi.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const publicDir = path.join(__dirname, "public");
const { port, asiApiKey, asiModel } = getRuntimeConfig();

const mimeTypes = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml"
};

function resolveStaticPath(requestPath) {
  const relativePath = requestPath === "/" || requestPath === "/index.html"
    ? "index.html"
    : requestPath.replace(/^\/+/, "");
  const resolvedPath = path.normalize(path.join(publicDir, relativePath));

  if (!resolvedPath.startsWith(publicDir)) {
    return null;
  }

  return resolvedPath;
}

function sendJson(response, statusCode, payload) {
  response.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  });
  response.end(JSON.stringify(payload));
}

function sendText(response, statusCode, payload) {
  response.writeHead(statusCode, {
    "Content-Type": "text/plain; charset=utf-8",
    "Cache-Control": "no-store"
  });
  response.end(payload);
}

async function serveStatic(response, requestPath) {
  try {
    const resolved = resolveStaticPath(requestPath);
    if (!resolved) {
      sendText(response, 404, "Not found");
      return;
    }

    const ext = path.extname(resolved);
    const content = await readFile(resolved);
    response.writeHead(200, {
      "Content-Type": mimeTypes[ext] || "application/octet-stream",
      "Cache-Control": "no-store"
    });
    response.end(content);
  } catch {
    sendText(response, 404, "Not found");
  }
}

async function readBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;

    request.on("data", (chunk) => {
      chunks.push(chunk);
      size += chunk.length;
      if (size > 1000000) {
        reject(new Error("Payload too large"));
        request.destroy();
      }
    });

    request.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error("Invalid JSON body"));
      }
    });

    request.on("error", reject);
  });
}

const server = createServer(async (request, response) => {
  try {
    const { method = "GET", url = "/" } = request;
    const pathname = new URL(url, `http://${request.headers.host || "localhost"}`).pathname;

    if (method === "GET" && pathname === "/api/health") {
      sendJson(response, 200, {
        ok: true,
        hasApiKey: Boolean(asiApiKey),
        model: asiModel
      });
      return;
    }

    if (method === "POST" && pathname === "/api/analyze") {
      const body = await readBody(request);
      const result = await analyzeContent(body.content);
      sendJson(response, 200, result);
      return;
    }

    if (method === "GET") {
      await serveStatic(response, pathname);
      return;
    }

    sendText(response, 405, "Method not allowed");
  } catch (error) {
    const normalizedError =
      error.message === "Missing ASI_ONE_API_KEY"
        ? createUserError(
            "Server is missing ASI_ONE_API_KEY. Add it to your environment before running the app.",
            500
          )
        : error;

    sendJson(response, normalizedError.statusCode || 500, {
      error: normalizedError.message || "Unexpected server error",
      details: normalizedError.details || null
    });
  }
});

server.listen(port, () => {
  console.log(`Suraksha Sathi running on http://localhost:${port}`);
});
