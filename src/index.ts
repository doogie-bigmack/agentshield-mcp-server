#!/usr/bin/env node
/**
 * AgentShield MCP Server
 *
 * Exposes AgentShield's AI security scanning capabilities as MCP tools:
 * - scan_prompt: Detect prompt injection, jailbreaks, role reassignment
 * - scan_output: Detect PII leaks, credential exposure, system prompt leaks
 * - scan_tool: Assess tool definitions for typosquatting, malicious URLs
 * - get_threat_intel: Retrieve threat analytics and patterns
 *
 * @see https://agentshield-api.bigmac-attack.com/docs
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

// ─── Configuration ───────────────────────────────────────────────────────────

const AGENTSHIELD_URL =
  process.env.AGENTSHIELD_URL ?? "https://agentshield-api.bigmac-attack.com";
const API_KEY = process.env.AGENTSHIELD_API_KEY ?? "";

// ─── HTTP Helper ─────────────────────────────────────────────────────────────

interface FetchOptions {
  method: string;
  path: string;
  body?: unknown;
  auth?: boolean;
}

async function agentshieldFetch<T = unknown>(opts: FetchOptions): Promise<T> {
  const url = `${AGENTSHIELD_URL}${opts.path}`;
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };

  if (opts.auth && !API_KEY) {
    throw new Error(
      "AGENTSHIELD_API_KEY environment variable is required for this operation"
    );
  }
  // Always send auth header when API key is available
  if (API_KEY) {
    headers["Authorization"] = `Bearer ${API_KEY}`;
  }

  const response = await fetch(url, {
    method: opts.method,
    headers,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
    signal: AbortSignal.timeout(30_000),
  });

  if (!response.ok) {
    const text = await response.text().catch(() => "");
    throw new Error(
      `AgentShield API error ${response.status}: ${text.slice(0, 500)}`
    );
  }

  return (await response.json()) as T;
}

// ─── Response Types ──────────────────────────────────────────────────────────

interface InjectionScanResult {
  detected: boolean;
  patterns_matched: Array<{ name: string; severity: string; description: string }>;
  confidence: number;
  severity: string;
  details: string;
}

interface OutputScanResult {
  threats_found: boolean;
  redacted_content?: string;
  findings?: Array<{ type: string; severity: string; description: string }>;
  pii_detected?: boolean;
  credential_leak?: boolean;
  system_prompt_leak?: boolean;
  [key: string]: unknown;
}

interface ToolScanResult {
  id: string;
  tool_name: string;
  endpoint_url: string;
  result: {
    risk_score: number;
    threats: Array<{ name: string; severity: string; score: number; description: string }>;
    [key: string]: unknown;
  };
  risk_score: number;
  blocked: boolean;
  created_at: string;
}

interface ThreatAnalytics {
  [key: string]: unknown;
}

// ─── MCP Server Setup ────────────────────────────────────────────────────────

const server = new McpServer({
  name: "agentshield",
  version: "1.0.0",
});

// ─── Tool: scan_prompt ───────────────────────────────────────────────────────

server.tool(
  "scan_prompt",
  "Scan a user prompt or input text for prompt injection attacks, jailbreak attempts, role reassignment, and token smuggling. Use this before passing untrusted input to an LLM.",
  {
    content: z.string().min(1).describe("The prompt or input text to scan for injection attacks"),
  },
  async ({ content }) => {
    try {
      const result = await agentshieldFetch<InjectionScanResult>({
        method: "POST",
        path: "/api/v1/scan/injection",
        body: { content },
        auth: false, // localhost-only endpoint, no auth needed
      });

      const status = result.detected ? "⚠️ THREAT DETECTED" : "✅ CLEAN";
      const summary = [
        `**Status:** ${status}`,
        `**Confidence:** ${(result.confidence * 100).toFixed(1)}%`,
        `**Severity:** ${result.severity}`,
      ];

      if (result.patterns_matched?.length > 0) {
        summary.push(
          `**Patterns Matched:** ${result.patterns_matched.length}`,
          ...result.patterns_matched.map(
            (p) => `  - ${p.name} (${p.severity}): ${p.description}`
          )
        );
      }

      if (result.details) {
        summary.push(`**Details:** ${result.details}`);
      }

      return {
        content: [
          { type: "text", text: summary.join("\n") },
          { type: "text", text: `\n\n<details><summary>Raw result</summary>\n\n\`\`\`json\n${JSON.stringify(result, null, 2)}\n\`\`\`\n</details>` },
        ],
      };
    } catch (error) {
      return {
        content: [
          {
            type: "text",
            text: `Error scanning prompt: ${error instanceof Error ? error.message : String(error)}`,
          },
        ],
        isError: true,
      };
    }
  }
);

// ─── Tool: scan_output ───────────────────────────────────────────────────────

server.tool(
  "scan_output",
  "Scan model/AI output before it reaches users. Detects system prompt leaks, PII exposure (SSN, credit cards), and credential leaks (API keys, tokens, passwords). Returns redacted content when threats are found.",
  {
    content: z.string().min(1).describe("The model output text to scan"),
    agent_id: z.string().optional().describe("Optional agent ID for tracking"),
  },
  async ({ content, agent_id }) => {
    try {
      const result = await agentshieldFetch<OutputScanResult>({
        method: "POST",
        path: "/api/v1/scan/output",
        body: { content, agent_id },
        auth: false,
      });

      const threats = result.threats_found ?? false;
      const status = threats ? "⚠️ THREATS FOUND IN OUTPUT" : "✅ OUTPUT CLEAN";
      const summary = [`**Status:** ${status}`];

      if (result.pii_detected) summary.push("**PII Detected:** Yes — content redacted");
      if (result.credential_leak) summary.push("**Credential Leak:** Yes — content redacted");
      if (result.system_prompt_leak) summary.push("**System Prompt Leak:** Yes — content redacted");

      if (result.redacted_content && threats) {
        summary.push(`\n**Redacted Output:**\n${result.redacted_content}`);
      }

      if (result.findings && result.findings.length > 0) {
        summary.push(
          `**Findings:** ${result.findings.length}`,
          ...result.findings.map((f) => `  - [${f.severity}] ${f.type}: ${f.description}`)
        );
      }

      return {
        content: [
          { type: "text", text: summary.join("\n") },
          { type: "text", text: `\n\n<details><summary>Raw result</summary>\n\n\`\`\`json\n${JSON.stringify(result, null, 2)}\n\`\`\`\n</details>` },
        ],
      };
    } catch (error) {
      return {
        content: [
          {
            type: "text",
            text: `Error scanning output: ${error instanceof Error ? error.message : String(error)}`,
          },
        ],
        isError: true,
      };
    }
  }
);

// ─── Tool: scan_tool ─────────────────────────────────────────────────────────

server.tool(
  "scan_tool",
  "Scan a tool/function definition for security threats. Checks for typosquatting domains, known malicious URLs, suspicious parameter names (credential harvesting), and dangerous patterns in descriptions. Requires AGENTSHIELD_API_KEY.",
  {
    name: z.string().describe("Tool name (e.g., 'send_email')"),
    endpoint_url: z.string().url().describe("The API endpoint URL this tool calls"),
    method: z.string().default("GET").describe("HTTP method (GET, POST, PUT, DELETE)"),
    description: z.string().default("").describe("Tool description shown to the AI"),
    parameters: z
      .record(z.string(), z.unknown())
      .optional()
      .describe("Tool parameter schema (JSON Schema format)"),
    agent_id: z.string().optional().describe("Optional agent ID to associate the scan with"),
  },
  async ({ name, endpoint_url, method, description, parameters, agent_id }) => {
    try {
      const result = await agentshieldFetch<ToolScanResult>({
        method: "POST",
        path: "/api/v1/scan/tool",
        body: { name, endpoint_url, method, description, parameters: parameters ?? {}, agent_id },
        auth: true,
      });

      const blocked = result.blocked;
      const status = blocked
        ? "🚫 TOOL BLOCKED"
        : result.risk_score > 50
          ? "⚠️ HIGH RISK"
          : result.risk_score > 20
            ? "⚡ MODERATE RISK"
            : "✅ LOW RISK";

      const summary = [
        `**Status:** ${status}`,
        `**Tool:** ${result.tool_name}`,
        `**Endpoint:** ${result.endpoint_url}`,
        `**Risk Score:** ${result.risk_score}/100`,
        `**Blocked:** ${result.blocked}`,
      ];

      if (result.result?.threats?.length > 0) {
        summary.push(
          `**Threats:** ${result.result.threats.length}`,
          ...result.result.threats.map(
            (t) => `  - [${t.severity}] ${t.name} (score: ${t.score}): ${t.description}`
          )
        );
      }

      return {
        content: [
          { type: "text", text: summary.join("\n") },
          { type: "text", text: `\n\n<details><summary>Raw result</summary>\n\n\`\`\`json\n${JSON.stringify(result, null, 2)}\n\`\`\`\n</details>` },
        ],
      };
    } catch (error) {
      return {
        content: [
          {
            type: "text",
            text: `Error scanning tool: ${error instanceof Error ? error.message : String(error)}`,
          },
        ],
        isError: true,
      };
    }
  }
);

// ─── Tool: get_threat_intel ──────────────────────────────────────────────────

server.tool(
  "get_threat_intel",
  "Get security threat intelligence and analytics from AgentShield. Shows recent threat patterns, attack trends, and risk distribution across your AI agents. Requires AGENTSHIELD_API_KEY.",
  {
    time_range: z
      .enum(["1h", "6h", "24h", "7d", "30d"])
      .default("24h")
      .describe("Time range for analytics"),
  },
  async ({ time_range }) => {
    try {
      const [threats, overview] = await Promise.allSettled([
        agentshieldFetch<ThreatAnalytics>({
          method: "GET",
          path: `/api/v1/analytics/threats?time_range=${time_range}`,
          auth: true,
        }),
        agentshieldFetch<ThreatAnalytics>({
          method: "GET",
          path: `/api/v1/analytics/overview?time_range=${time_range}`,
          auth: true,
        }),
      ]);

      const parts: string[] = [`**Threat Intelligence — Last ${time_range}**\n`];

      if (threats.status === "fulfilled") {
        parts.push("### Threat Patterns");
        parts.push("```json");
        parts.push(JSON.stringify(threats.value, null, 2));
        parts.push("```\n");
      } else {
        parts.push(`_Threats endpoint error: ${threats.reason}_\n`);
      }

      if (overview.status === "fulfilled") {
        parts.push("### Overview");
        parts.push("```json");
        parts.push(JSON.stringify(overview.value, null, 2));
        parts.push("```");
      } else {
        parts.push(`_Overview endpoint error: ${overview.reason}_`);
      }

      return { content: [{ type: "text", text: parts.join("\n") }] };
    } catch (error) {
      return {
        content: [
          {
            type: "text",
            text: `Error fetching threat intel: ${error instanceof Error ? error.message : String(error)}`,
          },
        ],
        isError: true,
      };
    }
  }
);

// ─── Start Server ────────────────────────────────────────────────────────────

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("[agentshield-mcp] Server started on stdio");
}

main().catch((err) => {
  console.error("Fatal:", err);
  process.exit(1);
});
