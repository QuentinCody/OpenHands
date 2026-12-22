import { describe, expect, it } from "vitest";
import type { MCPServerConfig } from "#/types/mcp-server";
import { REDACTED_MCP_SECRET_VALUE } from "#/utils/mcp-config";
import { redactMcpSecrets } from "#/utils/redact-mcp-secrets";

describe("redactMcpSecrets", () => {
  it("masks configured secret values wherever they appear in the text", () => {
    const server: MCPServerConfig = {
      id: "stdio-0",
      type: "stdio",
      command: "npx",
      env: { API_TOKEN: "env-secret-value" },
    };

    const redacted = redactMcpSecrets(
      "spawn failed: API_TOKEN=env-secret-value was rejected",
      server,
    );

    expect(redacted).toBe(
      `spawn failed: API_TOKEN=${REDACTED_MCP_SECRET_VALUE} was rejected`,
    );
  });

  it("masks secrets embedded in the server URL (userinfo and secret-named query params)", () => {
    const server: MCPServerConfig = {
      id: "shttp-0",
      type: "shttp",
      url: "https://user:urlpass123@mcp.example.com/mcp?api_key=querysecret456",
    };

    const redacted = redactMcpSecrets(
      "401 for url https://user:urlpass123@mcp.example.com/mcp?api_key=querysecret456",
      server,
    );

    expect(redacted).not.toContain("urlpass123");
    expect(redacted).not.toContain("querysecret456");
  });

  it("masks well-known token shapes even without a server config", () => {
    const redacted = redactMcpSecrets(
      "rejected github_pat_ABCDEFGHIJKLMNOPQRSTUV and xoxb-1234-abcd " +
        "with header Bearer sometoken12345",
    );

    expect(redacted).not.toContain("github_pat_ABCDEFGHIJKLMNOPQRSTUV");
    expect(redacted).not.toContain("xoxb-1234-abcd");
    expect(redacted).not.toContain("sometoken12345");
    expect(redacted).toContain(REDACTED_MCP_SECRET_VALUE);
  });

  it("masks both percent-encoded and decoded secret query values including plus signs", () => {
    // Arrange
    const server: MCPServerConfig = {
      id: "shttp-1",
      type: "shttp",
      url: "https://mcp.example.com/mcp?api_key=abc%2Fdef%2B123&token=part1+part2",
    };

    // Act
    const redactedRaw = redactMcpSecrets(
      "connect failed for https://mcp.example.com/mcp?api_key=abc%2Fdef%2B123&token=part1+part2",
      server,
    );
    const redactedDecoded = redactMcpSecrets(
      "rejected key abc/def+123 and token part1 part2",
      server,
    );

    // Assert
    expect(redactedRaw).not.toContain("abc%2Fdef%2B123");
    expect(redactedRaw).not.toContain("part1+part2");
    expect(redactedDecoded).not.toContain("abc/def+123");
    expect(redactedDecoded).not.toContain("part1 part2");
  });

  it("still masks password and secret query params when userinfo contains a malformed percent escape", () => {
    // Arrange
    const server: MCPServerConfig = {
      id: "shttp-2",
      type: "shttp",
      url: "https://user%ZZ:pass%21secret@mcp.example.com/mcp?api_key=querysecret789",
    };

    // Act
    const redacted = redactMcpSecrets(
      "401 for https://user%ZZ:pass%21secret@mcp.example.com/mcp?api_key=querysecret789 (decoded pass!secret)",
      server,
    );

    // Assert
    expect(redacted).not.toContain("pass%21secret");
    expect(redacted).not.toContain("pass!secret");
    expect(redacted).not.toContain("querysecret789");
  });

  it("does not treat the redaction placeholder or very short values as secrets", () => {
    const server: MCPServerConfig = {
      id: "stdio-0",
      type: "stdio",
      command: "npx",
      env: { UNCHANGED: REDACTED_MCP_SECRET_VALUE, REGION: "eu" },
    };

    // "eu" appears inside ordinary words; masking it would mangle the text.
    const text = "could not resolve eu endpoint";

    expect(redactMcpSecrets(text, server)).toBe(text);
  });
});
