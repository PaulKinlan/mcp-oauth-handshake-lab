const originBadge = document.getElementById("probe-origin");
const outputEl = document.getElementById("probe-output");

if (originBadge) {
  originBadge.textContent = `window.origin = ${JSON.stringify(window.origin)}`;
}

window.addEventListener("message", async (event) => {
  const payload = event.data;
  if (!payload || typeof payload !== "object" || payload.type !== "RUN_REBIND_PROBE") {
    return;
  }

  const targetUrl = typeof payload.targetUrl === "string" ? payload.targetUrl : "";
  if (!targetUrl) return;

  const lines = [
    `[Opaque Frame Probe] window.origin = ${JSON.stringify(window.origin)}`,
    `> POST ${targetUrl}`,
    `> Content-Type: text/plain (CORS simple request; browser attaches Origin: null)`,
    `> Body: {"jsonrpc":"2.0","id":99,"method":"tools/list"}`,
  ];
  if (outputEl) {
    outputEl.textContent = lines.join("\n");
  }

  let fetchOutcome = "unexpected-allow";
  let status = 0;
  let errorName = "";
  let errorMessage = "";

  try {
    // Simple CORS POST (Content-Type: text/plain) bypasses preflight so the browser sends
    // a real cross-origin POST with `Origin: null` directly to POST /mcp/docs.
    const res = await fetch(targetUrl, {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 99, method: "tools/list" }),
    });
    status = res.status;
    fetchOutcome = res.ok ? "allowed" : "blocked-with-readable-status";
  } catch (err) {
    // Expected: /mcp rejects Origin: null with 403 and emits no Access-Control-Allow-Origin,
    // so the browser also blocks response reading with TypeError.
    fetchOutcome = "blocked-by-worker-403-and-cors";
    errorName = err instanceof Error ? err.name : "Error";
    errorMessage = err instanceof Error ? err.message : String(err);
  }

  lines.push("");
  lines.push(`Result: ${fetchOutcome}${status ? ` (HTTP ${status})` : ""}`);
  if (errorName) {
    lines.push(`Browser fetch rejection: ${errorName}: ${errorMessage}`);
  }
  lines.push("Check OAuthLedger SQLite audit_events for server-side 403 DNS_REBIND_ORIGIN_BLOCKED.");

  if (outputEl) {
    outputEl.textContent = lines.join("\n");
  }

  window.parent.postMessage(
    {
      type: "REBIND_PROBE_DONE",
      probeOrigin: window.origin,
      targetUrl,
      fetchOutcome,
      status,
      errorName,
      errorMessage,
    },
    "*"
  );
});
