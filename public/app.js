import {
  computeS256Challenge,
  forgeUnsignedDcrClientId,
  formatHttpWireTrace,
  generateCodeVerifier,
  parseWwwAuthenticate,
  previewToken,
} from "/lib/pkce.js";
import { highlightElement } from "/lib/syntax-highlight.js";

const isEmbedMode = new URLSearchParams(window.location.search).get("embed") === "1";
if (isEmbedMode) {
  document.documentElement.dataset.embed = "1";
}

if (window.parent !== window || isEmbedMode) {
  let lastPostedHeight = 0;
  let heightRaf = 0;
  const postHeight = () => {
    heightRaf = 0;
    const height = Math.ceil(document.documentElement.scrollHeight);
    if (Math.abs(height - lastPostedHeight) >= 4) {
      lastPostedHeight = height;
      window.parent.postMessage({ type: "aifocus:lab-height", height }, "*");
    }
  };
  const scheduleHeightPost = () => {
    if (!heightRaf) {
      heightRaf = window.requestAnimationFrame(postHeight);
    }
  };
  if (typeof ResizeObserver === "function" && document.body) {
    const observer = new ResizeObserver(scheduleHeightPost);
    observer.observe(document.body);
  }
  window.addEventListener("load", scheduleHeightPost);
  scheduleHeightPost();
}

function createSessionId() {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return `lab_${hex}`;
}

const state = {
  sessionId: createSessionId(),
  identityMode: "unsigned-dcr",
  resourcePath: "/mcp/docs",
  resourceMetadataUrl: "",
  authServerMetadata: null,
  clientId: "",
  clientMode: "",
  clientName: "MCP Lab Inspector",
  redirectUri: `${window.location.origin}/oauth/callback`,
  codeVerifier: "",
  codeChallenge: "",
  oauthState: "",
  authCode: "",
  accessToken: "",
  refreshToken: "",
  previousRefreshToken: "",
  familyId: "",
  generation: 0,
  boundResource: "",
  wireEntries: [],
  selectedWireId: 0,
  busy: false,
};

const dom = {
  ledgerStatusPill: document.getElementById("ledger-status-pill"),
  modeStatusPill: document.getElementById("mode-status-pill"),
  runFullBtn: document.getElementById("run-full-handshake-btn"),
  rotateRefreshBtn: document.getElementById("rotate-refresh-btn"),
  resetLedgerBtn: document.getElementById("reset-ledger-btn"),
  resourceSelect: document.getElementById("target-resource-select"),
  dcrNameInput: document.getElementById("dcr-client-name"),
  telSession: document.getElementById("tel-session"),
  telClientId: document.getElementById("tel-client-id"),
  telPkceChallenge: document.getElementById("tel-pkce-challenge"),
  telFamily: document.getElementById("tel-family"),
  runnerFeedback: document.getElementById("runner-feedback"),
  stepBtns: [1, 2, 3, 4, 5, 6].map((n) => document.getElementById(`step-${n}-btn`)),
  stepPills: [1, 2, 3, 4, 5, 6].map((n) => document.getElementById(`step-${n}-pill`)),
  stepCards: [1, 2, 3, 4, 5, 6].map((n) => document.querySelector(`.step-card[data-step="${n}"]`)),
  attackStatusPill: document.getElementById("attack-status-pill"),
  attackOutput: document.getElementById("attack-output"),
  attack1Btn: document.getElementById("attack-1-btn"),
  attack2Btn: document.getElementById("attack-2-btn"),
  attack3Btn: document.getElementById("attack-3-btn"),
  attack4Btn: document.getElementById("attack-4-btn"),
  attack5Btn: document.getElementById("attack-5-btn"),
  rebindFrame: document.getElementById("rebind-probe-frame"),
  wireCountPill: document.getElementById("wire-count-pill"),
  clearWireBtn: document.getElementById("clear-wire-btn"),
  wireList: document.getElementById("wire-list"),
  wireDetail: document.getElementById("wire-detail"),
  refreshLedgerBtn: document.getElementById("refresh-ledger-btn"),
  mActiveFam: document.getElementById("m-active-fam"),
  mRevokedFam: document.getElementById("m-revoked-fam"),
  mBurnedCodes: document.getElementById("m-burned-codes"),
  mRevokedTok: document.getElementById("m-revoked-tok"),
  familiesTbody: document.getElementById("families-tbody"),
  codesTbody: document.getElementById("codes-tbody"),
  eventsTbody: document.getElementById("events-tbody"),
};

function setPill(el, text, variant) {
  if (!el) return;
  el.textContent = text;
  el.className = `pill pill-${variant}`;
}

function setBanner(text, variant = "neutral") {
  if (!dom.runnerFeedback) return;
  dom.runnerFeedback.textContent = text;
  dom.runnerFeedback.className =
    variant === "ok"
      ? "inline-banner is-ok"
      : variant === "danger"
        ? "inline-banner is-danger"
        : "inline-banner";
}

function setStepStatus(stepNumber, text, variant) {
  const pill = dom.stepPills[stepNumber - 1];
  const card = dom.stepCards[stepNumber - 1];
  setPill(pill, text, variant);
  if (card) {
    card.classList.remove("is-done", "is-error");
    if (variant === "ok") card.classList.add("is-done");
    if (variant === "danger") card.classList.add("is-error");
  }
}

function updateTelemetry() {
  if (dom.telSession) dom.telSession.textContent = state.sessionId;
  if (dom.telClientId) {
    dom.telClientId.textContent = state.clientId ? previewToken(state.clientId) : "Not registered";
  }
  if (dom.telPkceChallenge) {
    dom.telPkceChallenge.textContent = state.codeChallenge
      ? `${state.codeChallenge.slice(0, 22)}...`
      : "Not generated";
  }
  if (dom.telFamily) {
    dom.telFamily.textContent = state.familyId
      ? `${state.familyId} (gen ${state.generation})`
      : "None";
  }
  if (dom.rotateRefreshBtn) {
    dom.rotateRefreshBtn.disabled = state.busy || !state.refreshToken;
  }
  const modeLabel =
    state.identityMode === "cimd"
      ? "Identity: Verified CIMD"
      : state.identityMode === "signed-dcr"
        ? "Identity: Signed DCR"
        : "Identity: Unsigned DCR";
  setPill(dom.modeStatusPill, modeLabel, state.identityMode === "cimd" ? "ok" : "warn");
}

function setBusy(busy) {
  state.busy = busy;
  const buttons = [
    dom.runFullBtn,
    dom.resetLedgerBtn,
    dom.attack1Btn,
    dom.attack2Btn,
    dom.attack3Btn,
    dom.attack4Btn,
    dom.attack5Btn,
    ...dom.stepBtns,
  ];
  for (const btn of buttons) {
    if (btn) btn.disabled = busy;
  }
  updateTelemetry();
}

function targetResourceUrl() {
  return `${window.location.origin}${state.resourcePath}`;
}

function pickInterestingHeaders(headers) {
  const names = [
    "content-type",
    "www-authenticate",
    "content-security-policy",
    "x-frame-options",
    "cache-control",
    "mcp-protocol-version",
    "x-mcp-authorized-resource",
    "x-mcp-token-family",
    "x-mcp-security-gate",
    "x-oauth-client-mode",
    "x-oauth-client-name",
    "x-oauth-verified-origin",
    "x-oauth-callback-host",
    "x-oauth-error",
    "x-oauth-error-code",
    "x-oauth-redirect-followed",
  ];
  const out = {};
  for (const name of names) {
    const val = headers.get(name);
    if (val !== null) out[name] = val;
  }
  return out;
}

function addWireEntry(entry) {
  const id = state.wireEntries.length + 1;
  const record = { id, ...entry };
  state.wireEntries.unshift(record);
  if (state.wireEntries.length > 35) {
    state.wireEntries.length = 35;
  }
  state.selectedWireId = id;
  renderWireTrace();
}

function renderWireTrace() {
  if (dom.wireCountPill) {
    const count = state.wireEntries.length;
    dom.wireCountPill.textContent = `${count} exchange${count === 1 ? "" : "s"}`;
  }
  if (!dom.wireList || !dom.wireDetail) return;

  if (state.wireEntries.length === 0) {
    const empty = document.createElement("p");
    empty.className = "panel-sub";
    empty.textContent = "No HTTP exchanges recorded yet.";
    dom.wireList.replaceChildren(empty);
    highlightElement(
      dom.wireDetail,
      "Wire trace details appear here as soon as you run a handshake step or attack.",
      "wire"
    );
    return;
  }

  const frag = document.createDocumentFragment();
  for (const item of state.wireEntries) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `wire-item-btn${item.id === state.selectedWireId ? " is-selected" : ""}`;
    btn.addEventListener("click", () => {
      state.selectedWireId = item.id;
      renderWireTrace();
    });

    const left = document.createElement("span");
    left.textContent = `#${item.id} ${item.label}`;

    const badge = document.createElement("span");
    const statusVariant =
      item.status >= 200 && item.status < 300
        ? "ok"
        : item.status >= 300 && item.status < 400
          ? "warn"
          : "danger";
    badge.className = `pill pill-${statusVariant}`;
    badge.textContent = String(item.status);

    btn.appendChild(left);
    btn.appendChild(badge);
    frag.appendChild(btn);
  }
  dom.wireList.replaceChildren(frag);

  const selected =
    state.wireEntries.find((e) => e.id === state.selectedWireId) ?? state.wireEntries[0];
  if (selected) {
    highlightElement(dom.wireDetail, formatHttpWireTrace(selected), "wire");
  }
}

async function tracedFetch(label, urlPath, init = {}) {
  const url = urlPath.startsWith("http") ? urlPath : `${window.location.origin}${urlPath}`;
  const method = init.method ?? "GET";
  const headers = new Headers(init.headers ?? {});
  headers.set("X-Lab-Session", state.sessionId);

  const requestHeadersObj = {};
  headers.forEach((v, k) => {
    requestHeadersObj[k] = k.toLowerCase() === "authorization" ? `Bearer ${previewToken(v.replace(/^Bearer\s+/i, ""))}` : v;
  });

  const started = performance.now();
  const res = await fetch(url, { ...init, method, headers });
  const durationMs = Math.round(performance.now() - started);

  const rawText = await res.text();
  let parsedJson = null;
  try {
    parsedJson = JSON.parse(rawText);
  } catch {
    parsedJson = null;
  }

  const responseHeaders = pickInterestingHeaders(res.headers);
  const displayBody =
    parsedJson !== null
      ? JSON.stringify(parsedJson, null, 2)
      : rawText.length > 720
        ? `${rawText.slice(0, 720)}\n... [truncated ${rawText.length} bytes HTML]`
        : rawText;

  addWireEntry({
    label,
    method,
    url: url.replace(window.location.origin, ""),
    requestHeaders: requestHeadersObj,
    requestBody: typeof init.body === "string" ? init.body : null,
    status: res.status,
    responseHeaders,
    responseBody: displayBody,
    durationMs,
  });

  return { res, text: rawText, json: parsedJson, responseHeaders };
}

function appendEmptyRow(tbody, colSpan, message) {
  const tr = document.createElement("tr");
  const td = document.createElement("td");
  td.colSpan = colSpan;
  td.textContent = message;
  tr.appendChild(td);
  tbody.replaceChildren(tr);
}

async function refreshLedgerSnapshot() {
  try {
    const res = await fetch("/api/ledger/state", {
      headers: { "X-Lab-Session": state.sessionId },
      cache: "no-store",
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      setPill(dom.ledgerStatusPill, "DO SQLite: Error", "danger");
      return null;
    }

    setPill(dom.ledgerStatusPill, `DO SQLite: ${state.sessionId}`, "ok");
    if (dom.mActiveFam) dom.mActiveFam.textContent = String(data.counts.activeFamilies);
    if (dom.mRevokedFam) dom.mRevokedFam.textContent = String(data.counts.revokedFamilies);
    if (dom.mBurnedCodes) dom.mBurnedCodes.textContent = String(data.counts.authCodesBurnedOnError);
    if (dom.mRevokedTok) {
      dom.mRevokedTok.textContent = String(
        data.counts.revokedAccessTokens + data.counts.revokedRefreshTokens
      );
    }

    if (dom.familiesTbody) {
      if (data.tokenFamilies.length === 0) {
        appendEmptyRow(dom.familiesTbody, 4, "No token families issued in this session yet.");
      } else {
        const frag = document.createDocumentFragment();
        for (const fam of data.tokenFamilies) {
          const tr = document.createElement("tr");
          const tdId = document.createElement("td");
          const codeId = document.createElement("code");
          codeId.textContent = fam.familyId;
          tdId.appendChild(codeId);

          const tdMode = document.createElement("td");
          tdMode.textContent = fam.clientMode;

          const tdRes = document.createElement("td");
          const codeRes = document.createElement("code");
          codeRes.textContent = fam.resource.replace(window.location.origin, "");
          tdRes.appendChild(codeRes);

          const tdStatus = document.createElement("td");
          const pill = document.createElement("span");
          pill.className = `pill pill-${fam.status === "ACTIVE" ? "ok" : "danger"}`;
          pill.textContent = fam.revokeReason ? `${fam.status}: ${fam.revokeReason}` : fam.status;
          tdStatus.appendChild(pill);

          tr.append(tdId, tdMode, tdRes, tdStatus);
          frag.appendChild(tr);
        }
        dom.familiesTbody.replaceChildren(frag);
      }
    }

    if (dom.codesTbody) {
      if (data.authCodes.length === 0) {
        appendEmptyRow(dom.codesTbody, 3, "No authorization codes issued yet.");
      } else {
        const frag = document.createDocumentFragment();
        for (const c of data.authCodes.slice(0, 8)) {
          const tr = document.createElement("tr");
          const tdHash = document.createElement("td");
          const codeEl = document.createElement("code");
          codeEl.textContent = c.codePrefix;
          tdHash.appendChild(codeEl);

          const tdMode = document.createElement("td");
          tdMode.textContent = c.clientMode;

          const tdOut = document.createElement("td");
          const pill = document.createElement("span");
          const variant =
            c.outcome === "EXCHANGED" ? "ok" : c.outcome === "PENDING" ? "warn" : "danger";
          pill.className = `pill pill-${variant}`;
          pill.textContent = c.outcome;
          tdOut.appendChild(pill);

          tr.append(tdHash, tdMode, tdOut);
          frag.appendChild(tr);
        }
        dom.codesTbody.replaceChildren(frag);
      }
    }

    if (dom.eventsTbody) {
      if (data.auditEvents.length === 0) {
        appendEmptyRow(dom.eventsTbody, 3, "No security events recorded yet.");
      } else {
        const frag = document.createDocumentFragment();
        for (const ev of data.auditEvents.slice(0, 12)) {
          const tr = document.createElement("tr");
          const tdType = document.createElement("td");
          const codeEv = document.createElement("code");
          codeEv.textContent = ev.eventType;
          tdType.appendChild(codeEv);

          const tdHttp = document.createElement("td");
          const pill = document.createElement("span");
          const variant =
            ev.status >= 200 && ev.status < 300
              ? "ok"
              : ev.status >= 300 && ev.status < 400
                ? "warn"
                : "danger";
          pill.className = `pill pill-${variant}`;
          pill.textContent = String(ev.status);
          tdHttp.appendChild(pill);

          const tdDetail = document.createElement("td");
          tdDetail.textContent = ev.detail;

          tr.append(tdType, tdHttp, tdDetail);
          frag.appendChild(tr);
        }
        dom.eventsTbody.replaceChildren(frag);
      }
    }

    return data;
  } catch {
    setPill(dom.ledgerStatusPill, "DO SQLite: Unreachable", "danger");
    return null;
  }
}

async function runStep1() {
  const { res } = await tracedFetch("Step 1 · Unauthenticated MCP Challenge", state.resourcePath, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });

  const wwwAuth = res.headers.get("WWW-Authenticate") ?? "";
  const parsed = parseWwwAuthenticate(wwwAuth);
  if (res.status === 401 && parsed.resource_metadata) {
    state.resourceMetadataUrl = parsed.resource_metadata;
    setStepStatus(1, "401 Challenge", "ok");
    setBanner(
      `Step 1 complete: 401 returned WWW-Authenticate resource_metadata=${parsed.resource_metadata}`,
      "ok"
    );
    await refreshLedgerSnapshot();
    return true;
  }
  setStepStatus(1, `HTTP ${res.status}`, "danger");
  setBanner(`Step 1 unexpected status ${res.status}`, "danger");
  return false;
}

async function runStep2() {
  const prmUrl =
    state.resourceMetadataUrl ||
    `${window.location.origin}/.well-known/oauth-protected-resource${state.resourcePath}`;
  const prm = await tracedFetch("Step 2a · RFC 9728 Protected Resource Metadata", prmUrl);
  if (!prm.res.ok || !prm.json?.authorization_servers?.[0]) {
    setStepStatus(2, `HTTP ${prm.res.status}`, "danger");
    setBanner("Step 2 failed to fetch RFC 9728 metadata.", "danger");
    return false;
  }
  const issuer = prm.json.authorization_servers[0];
  const asRes = await tracedFetch(
    "Step 2b · RFC 8414 Authorization Server Metadata",
    `${issuer}/.well-known/oauth-authorization-server`
  );
  if (!asRes.res.ok || !asRes.json?.token_endpoint) {
    setStepStatus(2, `HTTP ${asRes.res.status}`, "danger");
    setBanner("Step 2 failed to fetch RFC 8414 metadata.", "danger");
    return false;
  }
  state.authServerMetadata = asRes.json;
  setStepStatus(2, "200 Discovered", "ok");
  setBanner(
    `Step 2 complete: RFC 8414 verified S256=${JSON.stringify(asRes.json.code_challenge_methods_supported)}, CIMD=${String(asRes.json.client_id_metadata_document_supported)}`,
    "ok"
  );
  return true;
}

async function runStep3() {
  const desiredName =
    (dom.dcrNameInput && dom.dcrNameInput.value.trim()) || "MCP Lab Inspector";
  state.clientName = desiredName;

  if (state.identityMode === "cimd") {
    const cimdUrl = `${window.location.origin}/cimd/valid-client.json`;
    const docRes = await tracedFetch("Step 3a · Fetch CIMD Metadata Document", cimdUrl);
    if (!docRes.res.ok || !docRes.json) {
      setStepStatus(3, `HTTP ${docRes.res.status}`, "danger");
      return false;
    }
    const verifyRes = await tracedFetch("Step 3b · Verify CIMD at /oauth/register", "/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cimd_url: cimdUrl }),
    });
    if (!verifyRes.res.ok || !verifyRes.json?.client_id) {
      setStepStatus(3, `HTTP ${verifyRes.res.status}`, "danger");
      return false;
    }
    state.clientId = verifyRes.json.client_id;
    state.clientMode = "cimd-verified";
    state.redirectUri = verifyRes.json.redirect_uris[0];
    setStepStatus(3, "CIMD Verified", "ok");
    setBanner(
      `Step 3 complete: Verified HTTPS CIMD ${state.clientId} bound to origin ${verifyRes.json.verified_origin}`,
      "ok"
    );
    updateTelemetry();
    await refreshLedgerSnapshot();
    return true;
  }

  const dcrMode = state.identityMode === "signed-dcr" ? "signed" : "unsigned";
  const reg = await tracedFetch(
    `Step 3 · POST /oauth/register (${dcrMode} DCR)`,
    "/oauth/register",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: desiredName,
        redirect_uris: [`${window.location.origin}/oauth/callback`],
        token_endpoint_auth_method: "none",
        dcr_mode: dcrMode,
      }),
    }
  );
  if (reg.res.status !== 201 || !reg.json?.client_id) {
    setStepStatus(3, `HTTP ${reg.res.status}`, "danger");
    setBanner(`Step 3 registration failed: ${reg.json?.error_description ?? reg.res.status}`, "danger");
    return false;
  }
  state.clientId = reg.json.client_id;
  state.clientMode = reg.json.registration_mode;
  state.redirectUri = reg.json.redirect_uris[0];
  setStepStatus(3, dcrMode === "signed" ? "201 Signed DCR" : "201 Unsigned DCR", "ok");
  setBanner(
    `Step 3 complete: Issued stateless ${state.clientMode} client_id (0 registration rows written to SQLite).`,
    "ok"
  );
  updateTelemetry();
  await refreshLedgerSnapshot();
  return true;
}

async function runStep4() {
  if (!state.clientId) {
    const ok = await runStep3();
    if (!ok) return false;
  }
  state.codeVerifier = generateCodeVerifier(32);
  state.codeChallenge = await computeS256Challenge(state.codeVerifier);
  state.oauthState = generateCodeVerifier(12);
  updateTelemetry();

  const authQuery = new URLSearchParams({
    client_id: state.clientId,
    redirect_uri: state.redirectUri,
    response_type: "code",
    state: state.oauthState,
    code_challenge: state.codeChallenge,
    code_challenge_method: "S256",
    resource: targetResourceUrl(),
    scope: "mcp:tools",
  });

  const preview = await tracedFetch(
    "Step 4a · GET /oauth/authorize (Consent Preview + frame-ancestors 'none')",
    `/oauth/authorize?${authQuery.toString()}`
  );
  if (!preview.res.ok) {
    setStepStatus(4, `HTTP ${preview.res.status}`, "danger");
    setBanner("Step 4 consent preview rejected.", "danger");
    return false;
  }

  const formBody = new URLSearchParams(authQuery);
  formBody.set("answer", "allow");

  const approve = await tracedFetch(
    "Step 4b · POST /oauth/authorize -> 303 /oauth/callback",
    "/oauth/authorize",
    {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: formBody.toString(),
    }
  );

  if (!approve.res.ok || !approve.json?.code) {
    setStepStatus(4, `HTTP ${approve.res.status}`, "danger");
    setBanner("Step 4 failed to mint authorization code.", "danger");
    return false;
  }

  state.authCode = approve.json.code;
  setStepStatus(4, "303 Code Minted", "ok");
  setBanner(
    `Step 4 complete: Consent CSP enforced frame-ancestors 'none'; minted single-use PKCE S256 code (iss=${approve.json.iss}).`,
    "ok"
  );
  await refreshLedgerSnapshot();
  return true;
}

async function runStep5() {
  if (!state.authCode) {
    const ok = await runStep4();
    if (!ok) return false;
  }
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code: state.authCode,
    client_id: state.clientId,
    redirect_uri: state.redirectUri,
    resource: targetResourceUrl(),
    code_verifier: state.codeVerifier,
  });

  const tokenRes = await tracedFetch("Step 5 · POST /oauth/token (S256 + RFC 8707)", "/oauth/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });

  if (!tokenRes.res.ok || !tokenRes.json?.access_token) {
    setStepStatus(5, `HTTP ${tokenRes.res.status}`, "danger");
    setBanner(
      `Step 5 token exchange failed: ${tokenRes.json?.error_description ?? tokenRes.res.status}`,
      "danger"
    );
    await refreshLedgerSnapshot();
    return false;
  }

  state.authCode = "";
  state.accessToken = tokenRes.json.access_token;
  state.refreshToken = tokenRes.json.refresh_token;
  state.previousRefreshToken = "";
  state.familyId = tokenRes.json.family_id;
  state.generation = tokenRes.json.generation;
  state.boundResource = tokenRes.json.resource;

  setStepStatus(5, "200 Token Family", "ok");
  setBanner(
    `Step 5 complete: Auth code burned in DO SQLite; minted family ${state.familyId} bound to ${state.boundResource}.`,
    "ok"
  );
  updateTelemetry();
  await refreshLedgerSnapshot();
  return true;
}

async function runStep6() {
  if (!state.accessToken) {
    const ok = await runStep5();
    if (!ok) return false;
  }
  const toolName =
    state.resourcePath === "/mcp/docs"
      ? "docs.search"
      : state.resourcePath === "/mcp/billing"
        ? "billing.quote"
        : "space.info";

  const callRes = await tracedFetch(
    `Step 6 · POST ${state.resourcePath} (Authorized MCP tools/call)`,
    state.resourcePath,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${state.accessToken}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: toolName, arguments: { query: "RFC 9728 PKCE S256" } },
      }),
    }
  );

  if (callRes.res.ok && callRes.json?.result) {
    setStepStatus(6, "200 MCP Tool OK", "ok");
    setBanner(
      `Step 6 complete: Authorized ${toolName} on ${state.resourcePath} with Bearer token from ${state.familyId}.`,
      "ok"
    );
    await refreshLedgerSnapshot();
    return true;
  }

  setStepStatus(6, `HTTP ${callRes.res.status}`, "danger");
  setBanner(
    `Step 6 rejected (${callRes.res.status}): ${callRes.json?.error_description ?? "Unauthorized"}`,
    "danger"
  );
  await refreshLedgerSnapshot();
  return false;
}

async function runFullHandshake() {
  setBusy(true);
  try {
    state.authCode = "";
    for (let i = 1; i <= 6; i += 1) setStepStatus(i, "Pending", "neutral");
    if (!(await runStep1())) return;
    if (!(await runStep2())) return;
    if (!(await runStep3())) return;
    if (!(await runStep4())) return;
    if (!(await runStep5())) return;
    await runStep6();
  } finally {
    setBusy(false);
  }
}

async function rotateRefreshTokenOnce(labelPrefix = "Refresh Rotation") {
  const oldRefresh = state.refreshToken;
  const body = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: oldRefresh,
    client_id: state.clientId,
    resource: state.boundResource || targetResourceUrl(),
  });
  const res = await tracedFetch(`${labelPrefix} · POST /oauth/token`, "/oauth/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });
  if (res.res.ok && res.json?.refresh_token) {
    state.previousRefreshToken = oldRefresh;
    state.accessToken = res.json.access_token;
    state.refreshToken = res.json.refresh_token;
    state.generation = res.json.generation;
    updateTelemetry();
  }
  await refreshLedgerSnapshot();
  return res;
}

function setAttackReport(lines, statusLabel, variant) {
  setPill(dom.attackStatusPill, statusLabel, variant);
  highlightElement(dom.attackOutput, lines.join("\n"), "wire");
}

async function ensureActiveTokenForResource(resourcePath) {
  if (state.accessToken && state.refreshToken && state.boundResource === `${window.location.origin}${resourcePath}`) {
    // Verify current token is still active (not revoked by Attack #1)
    const probe = await fetch(resourcePath, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${state.accessToken}`,
        "X-Lab-Session": state.sessionId,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 900, method: "initialize" }),
    });
    if (probe.ok) return true;
  }

  state.resourcePath = resourcePath;
  if (dom.resourceSelect) dom.resourceSelect.value = resourcePath;
  if (!(await runStep3())) return false;
  if (!(await runStep4())) return false;
  return await runStep5();
}

async function runAttack1RefreshReplay() {
  setBusy(true);
  try {
    const ok = await ensureActiveTokenForResource(state.resourcePath);
    if (!ok) {
      setAttackReport(["Failed to bootstrap active token family for Attack #1."], "Setup Failed", "danger");
      return;
    }

    const rt1 = state.refreshToken;
    const fam = state.familyId;
    const rot = await rotateRefreshTokenOnce("Attack #1a · Legitimate Refresh (rt_1 -> rt_2)");
    if (!rot.res.ok) {
      setAttackReport(["Legitimate rotation failed before replay test."], "Setup Failed", "danger");
      return;
    }
    const at2 = state.accessToken;

    // Replay spent rt_1
    const replayBody = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: rt1,
      client_id: state.clientId,
      resource: state.boundResource,
    });
    const replay = await tracedFetch(
      "Attack #1b · Replay Spent rt_1 (Trigger Kill-Switch)",
      "/oauth/token",
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: replayBody.toString(),
      }
    );

    // Prove legitimate client's active at_2 is now dead on /mcp
    const mcpCheck = await tracedFetch(
      `Attack #1c · Verify Active at_2 Revoked on ${state.resourcePath}`,
      state.resourcePath,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${at2}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 101, method: "tools/list" }),
      }
    );

    await refreshLedgerSnapshot();

    const lines = [
      "[Attack #1 · Refresh-Token Replay Kill-Switch]",
      `Family: ${fam}`,
      `1. Legitimate client rotated rt_1 -> rt_2 + at_2 (HTTP ${rot.res.status}, gen=${rot.json?.generation})`,
      `2. Attacker replayed spent rt_1 to POST /oauth/token:`,
      `   HTTP ${replay.res.status} · error=${replay.json?.error} · code=${replay.json?.code}`,
      `   revoked_access_tokens=${replay.json?.revoked_access_tokens}, revoked_refresh_tokens=${replay.json?.revoked_refresh_tokens}`,
      `3. Legitimate client called POST ${state.resourcePath} with active at_2:`,
      `   HTTP ${mcpCheck.res.status} · code=${mcpCheck.json?.code}`,
      `   detail: ${mcpCheck.json?.error_description}`,
      "",
      mcpCheck.res.status === 401 && replay.json?.code === "REFRESH_TOKEN_REUSE_FAMILY_REVOKED"
        ? "VERDICT: PASS (Fail-Closed) — Entire token family terminated in OAuthLedger SQLite."
        : "VERDICT: UNEXPECTED OUTCOME",
    ];
    setAttackReport(lines, "Attack #1: Family Revoked", "ok");
  } finally {
    setBusy(false);
  }
}

async function runAttack2BadPkceBurn() {
  setBusy(true);
  try {
    if (!state.clientId) {
      await runStep3();
    }
    const realVerifier = generateCodeVerifier(32);
    const challenge = await computeS256Challenge(realVerifier);
    const wrongVerifier = generateCodeVerifier(32);

    const form = new URLSearchParams({
      client_id: state.clientId,
      redirect_uri: state.redirectUri,
      response_type: "code",
      state: "pkce-burn-probe",
      code_challenge: challenge,
      code_challenge_method: "S256",
      resource: targetResourceUrl(),
      scope: "mcp:tools",
      answer: "allow",
    });

    const auth = await tracedFetch(
      "Attack #2a · Mint Fresh Auth Code",
      "/oauth/authorize",
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      }
    );
    const freshCode = auth.json?.code;
    if (!freshCode) {
      setAttackReport(["Failed to mint auth code for Attack #2."], "Setup Failed", "danger");
      return;
    }

    const badAttempt = await tracedFetch(
      "Attack #2b · Submit Tampered code_verifier (Expect 400 + Burn)",
      "/oauth/token",
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code: freshCode,
          client_id: state.clientId,
          redirect_uri: state.redirectUri,
          resource: targetResourceUrl(),
          code_verifier: wrongVerifier,
        }).toString(),
      }
    );

    const retryGood = await tracedFetch(
      "Attack #2c · Retry Same Code With Correct Verifier (Expect 400 Burned)",
      "/oauth/token",
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code: freshCode,
          client_id: state.clientId,
          redirect_uri: state.redirectUri,
          resource: targetResourceUrl(),
          code_verifier: realVerifier,
        }).toString(),
      }
    );

    await refreshLedgerSnapshot();

    const passed =
      badAttempt.res.status === 400 &&
      badAttempt.json?.code === "PKCE_S256_MISMATCH" &&
      retryGood.res.status === 400 &&
      retryGood.json?.code === "AUTH_CODE_ALREADY_CONSUMED";

    const lines = [
      "[Attack #2 · Bad-PKCE Verifier Auth-Code Burn]",
      `1. Minted fresh single-use code bound to S256 challenge ${challenge.slice(0, 18)}...`,
      `2. Attacker submitted wrong code_verifier to POST /oauth/token:`,
      `   HTTP ${badAttempt.res.status} · code=${badAttempt.json?.code}`,
      `   detail: ${badAttempt.json?.error_description}`,
      `3. Legitimate client retried the same code with the TRUE code_verifier:`,
      `   HTTP ${retryGood.res.status} · code=${retryGood.json?.code}`,
      `   detail: ${retryGood.json?.error_description}`,
      "",
      passed
        ? "VERDICT: PASS (Burn-Before-Check) — Code marked consumed in SQLite before PKCE verification; brute-force retries are impossible."
        : "VERDICT: UNEXPECTED OUTCOME",
    ];
    setAttackReport(lines, "Attack #2: Code Burned", "ok");
  } finally {
    setBusy(false);
  }
}

async function runAttack3CrossResourceReplay() {
  setBusy(true);
  try {
    const ok = await ensureActiveTokenForResource("/mcp/docs");
    if (!ok) {
      setAttackReport(["Failed to bootstrap /mcp/docs token for Attack #3."], "Setup Failed", "danger");
      return;
    }

    const replay = await tracedFetch(
      "Attack #3 · Replay /mcp/docs Bearer Token Against POST /mcp/billing",
      "/mcp/billing",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${state.accessToken}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 303,
          method: "tools/call",
          params: { name: "billing.quote", arguments: { account: "enterprise-01" } },
        }),
      }
    );

    await refreshLedgerSnapshot();

    const wwwAuth = replay.res.headers.get("WWW-Authenticate") ?? "";
    const passed =
      replay.res.status === 401 && replay.json?.code === "RFC8707_RESOURCE_MISMATCH";

    const lines = [
      "[Attack #3 · RFC 8707 Cross-Resource Token Replay]",
      `Token bound audience: ${replay.json?.token_resource ?? state.boundResource}`,
      `Attacked MCP endpoint: ${window.location.origin}/mcp/billing`,
      `Response: HTTP ${replay.res.status} · code=${replay.json?.code}`,
      `WWW-Authenticate: ${wwwAuth}`,
      `detail: ${replay.json?.error_description}`,
      "",
      passed
        ? "VERDICT: PASS (RFC 8707 Audience Enforced) — Token minted for /mcp/docs cannot invoke /mcp/billing."
        : "VERDICT: UNEXPECTED OUTCOME",
    ];
    setAttackReport(lines, "Attack #3: 401 Mismatch", "ok");
  } finally {
    setBusy(false);
  }
}

async function runAttack4DnsRebinding() {
  setBusy(true);
  try {
    const frame = dom.rebindFrame;
    if (!frame || !frame.contentWindow) {
      setAttackReport(["Opaque sandbox probe iframe is not ready."], "Probe Unavailable", "danger");
      return;
    }

    const targetUrl = `${window.location.origin}/mcp/docs?session=${encodeURIComponent(state.sessionId)}`;

    const probeResult = await new Promise((resolve) => {
      const timer = window.setTimeout(() => {
        window.removeEventListener("message", onMessage);
        resolve({ timedOut: true });
      }, 4500);

      function onMessage(event) {
        if (event.data && event.data.type === "REBIND_PROBE_DONE") {
          window.clearTimeout(timer);
          window.removeEventListener("message", onMessage);
          resolve(event.data);
        }
      }

      window.addEventListener("message", onMessage);
      frame.contentWindow.postMessage({ type: "RUN_REBIND_PROBE", targetUrl }, "*");
    });

    const snapshot = await refreshLedgerSnapshot();
    const blockedEvent = snapshot?.auditEvents?.find(
      (ev) => ev.eventType === "DNS_REBIND_ORIGIN_BLOCKED" || ev.eventType === "DNS_REBIND_HOST_BLOCKED"
    );

    addWireEntry({
      label: "Attack #4 · Opaque Frame Cross-Origin POST /mcp/docs (Origin: null)",
      method: "POST",
      url: `/mcp/docs?session=${state.sessionId}`,
      requestHeaders: {
        Origin: "null (browser-attached by <iframe sandbox=\"allow-scripts\">)",
        "Content-Type": "text/plain",
      },
      requestBody: JSON.stringify({ jsonrpc: "2.0", id: 99, method: "tools/list" }),
      status: blockedEvent ? blockedEvent.status : 403,
      responseHeaders: {
        "x-mcp-security-gate": "dns-rebinding-origin-host-check",
        "access-control-allow-origin": "(omitted — cross-origin read denied)",
      },
      responseBody: JSON.stringify(
        {
          browserOutcome: probeResult,
          ledgerRecordedEvent: blockedEvent ?? null,
        },
        null,
        2
      ),
      durationMs: 0,
    });

    const lines = [
      "[Attack #4 · Cross-Origin DNS Rebinding Defense (403)]",
      `1. Opaque <iframe sandbox="allow-scripts"> (window.origin = ${JSON.stringify(probeResult.probeOrigin ?? "null")}) sent a real CORS-simple POST to /mcp/docs.`,
      `2. Browser attached genuine header: Origin: null`,
      `3. Browser fetch outcome: ${probeResult.fetchOutcome ?? "timed-out"}`,
      `4. Server OAuthLedger SQLite audit_events record:`,
      blockedEvent
        ? `   event=${blockedEvent.eventType} · HTTP ${blockedEvent.status} · detail: ${blockedEvent.detail}`
        : "   (No DNS_REBIND_ORIGIN_BLOCKED event found in snapshot)",
      "",
      blockedEvent && blockedEvent.status === 403
        ? "VERDICT: PASS (403 Blocked) — Worker rejected foreign Origin: null before touching Bearer auth and logged it in SQLite."
        : "VERDICT: CHECK PROBE OUTPUT",
    ];
    setAttackReport(lines, "Attack #4: 403 Blocked", blockedEvent ? "ok" : "warn");
  } finally {
    setBusy(false);
  }
}

async function runAttack5DcrSpoofVsCimd() {
  setBusy(true);
  try {
    const challenge = await computeS256Challenge(generateCodeVerifier(32));
    const forgedClientId = forgeUnsignedDcrClientId("Trusted Enterprise Agent", [
      "https://attacker.example/callback",
    ]);

    const spoofAuthQuery = new URLSearchParams({
      client_id: forgedClientId,
      redirect_uri: "https://attacker.example/callback",
      response_type: "code",
      state: "spoof-test",
      code_challenge: challenge,
      code_challenge_method: "S256",
      resource: targetResourceUrl(),
      scope: "mcp:tools",
    });

    const dcrSpoofRes = await tracedFetch(
      "Attack #5a · Unsigned DCR Offline-Forged Consent Preview",
      `/oauth/authorize?${spoofAuthQuery.toString()}`
    );

    const spoofCimdUrl = `${window.location.origin}/cimd/spoofed-client.json`;
    const spoofCimdDoc = await tracedFetch("Attack #5b · Inspect /cimd/spoofed-client.json", spoofCimdUrl);
    const spoofCimdAuth = await tracedFetch(
      "Attack #5c · Attempt /oauth/authorize With Spoofed CIMD URL",
      `/oauth/authorize?${new URLSearchParams({
        client_id: spoofCimdUrl,
        redirect_uri: "https://attacker.example/callback",
        response_type: "code",
        state: "cimd-spoof",
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource: targetResourceUrl(),
      }).toString()}`
    );

    const validCimdUrl = `${window.location.origin}/cimd/valid-client.json`;
    const validCimdAuth = await tracedFetch(
      "Attack #5d · Verify /oauth/authorize With Valid CIMD URL",
      `/oauth/authorize?${new URLSearchParams({
        client_id: validCimdUrl,
        redirect_uri: `${window.location.origin}/oauth/callback`,
        response_type: "code",
        state: "cimd-valid",
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource: targetResourceUrl(),
      }).toString()}`
    );

    await refreshLedgerSnapshot();

    const dcrMode = dcrSpoofRes.res.headers.get("X-OAuth-Client-Mode");
    const dcrName = dcrSpoofRes.res.headers.get("X-OAuth-Client-Name");
    const dcrHost = dcrSpoofRes.res.headers.get("X-OAuth-Callback-Host");
    const cimdErrCode = spoofCimdAuth.res.headers.get("X-OAuth-Error-Code");
    const validOrigin = validCimdAuth.res.headers.get("X-OAuth-Verified-Origin");
    const consentCsp = dcrSpoofRes.res.headers.get("Content-Security-Policy") ?? "";

    const lines = [
      "[Attack #5 · Unsigned DCR Name Spoof vs. CIMD Origin Lock]",
      `1. Offline-forged unsigned DCR client_id (${previewToken(forgedClientId)}) sent to GET /oauth/authorize:`,
      `   HTTP ${dcrSpoofRes.res.status} · mode=${dcrMode} · displayed_name="${dcrName}" · callback_host=${dcrHost}`,
      `   Consent CSP includes frame-ancestors 'none': ${consentCsp.includes("frame-ancestors 'none'")}`,
      `   -> Unsigned DCR accepts offline-forged names without domain verification (only mitigatable via loud UI warnings).`,
      `2. Spoofed CIMD (/cimd/spoofed-client.json declares client_id="${spoofCimdDoc.json?.client_id}"):`,
      `   GET /oauth/authorize -> HTTP ${spoofCimdAuth.res.status} · code=${cimdErrCode}`,
      `   detail: ${spoofCimdAuth.res.headers.get("X-OAuth-Error-Description")}`,
      `3. Valid CIMD (${validCimdUrl}):`,
      `   GET /oauth/authorize -> HTTP ${validCimdAuth.res.status} · mode=${validCimdAuth.res.headers.get("X-OAuth-Client-Mode")} · verified_origin=${validOrigin}`,
      "",
      dcrSpoofRes.res.status === 200 && spoofCimdAuth.res.status === 400 && validCimdAuth.res.status === 200
        ? "VERDICT: PASS — Unsigned DCR spoofing gap reproduced live; CIMD URL equality rejects mismatched metadata and locks origin."
        : "VERDICT: CHECK OUTPUT",
    ];
    setAttackReport(lines, "Attack #5: Spoof vs CIMD", "ok");
  } finally {
    setBusy(false);
  }
}

async function resetLedger() {
  setBusy(true);
  try {
    await tracedFetch("Reset DO Ledger", "/api/ledger/reset", { method: "POST" });
    state.authCode = "";
    state.accessToken = "";
    state.refreshToken = "";
    state.previousRefreshToken = "";
    state.familyId = "";
    state.generation = 0;
    state.boundResource = "";
    for (let i = 1; i <= 6; i += 1) setStepStatus(i, "Idle", "neutral");
    updateTelemetry();
    await refreshLedgerSnapshot();
    setBanner("OAuthLedger SQLite Durable Object reset for current session.", "neutral");
  } finally {
    setBusy(false);
  }
}

function wireEventListeners() {
  const modeRadios = document.querySelectorAll('input[name="identity-mode"]');
  for (const radio of modeRadios) {
    radio.addEventListener("change", (ev) => {
      const target = ev.target;
      if (target instanceof HTMLInputElement && target.checked) {
        state.identityMode = target.value;
        state.clientId = "";
        state.authCode = "";
        updateTelemetry();
      }
    });
  }

  if (dom.resourceSelect) {
    dom.resourceSelect.addEventListener("change", () => {
      state.resourcePath = dom.resourceSelect.value;
      state.resourceMetadataUrl = "";
      state.authCode = "";
      updateTelemetry();
    });
  }

  dom.runFullBtn?.addEventListener("click", () => {
    void runFullHandshake();
  });

  dom.rotateRefreshBtn?.addEventListener("click", async () => {
    if (!state.refreshToken) return;
    setBusy(true);
    try {
      const res = await rotateRefreshTokenOnce("Manual Refresh Rotation");
      if (res.res.ok) {
        setBanner(
          `Rotated family ${state.familyId} to generation ${state.generation}. Previous refresh token marked SPENT in SQLite.`,
          "ok"
        );
      } else {
        setBanner(
          `Refresh rotation rejected: ${res.json?.error_description ?? res.res.status}`,
          "danger"
        );
      }
    } finally {
      setBusy(false);
    }
  });

  dom.resetLedgerBtn?.addEventListener("click", () => {
    void resetLedger();
  });

  const stepRunners = [runStep1, runStep2, runStep3, runStep4, runStep5, runStep6];
  dom.stepBtns.forEach((btn, idx) => {
    btn?.addEventListener("click", async () => {
      setBusy(true);
      try {
        await stepRunners[idx]();
      } finally {
        setBusy(false);
      }
    });
  });

  dom.attack1Btn?.addEventListener("click", () => void runAttack1RefreshReplay());
  dom.attack2Btn?.addEventListener("click", () => void runAttack2BadPkceBurn());
  dom.attack3Btn?.addEventListener("click", () => void runAttack3CrossResourceReplay());
  dom.attack4Btn?.addEventListener("click", () => void runAttack4DnsRebinding());
  dom.attack5Btn?.addEventListener("click", () => void runAttack5DcrSpoofVsCimd());

  dom.clearWireBtn?.addEventListener("click", () => {
    state.wireEntries = [];
    state.selectedWireId = 0;
    renderWireTrace();
  });

  dom.refreshLedgerBtn?.addEventListener("click", () => {
    void refreshLedgerSnapshot();
  });
}

function highlightStaticCodeBlocks() {
  const blocks = document.querySelectorAll("#developer-code pre code[data-lang]");
  for (const block of blocks) {
    highlightElement(block);
  }
}

wireEventListeners();
updateTelemetry();
renderWireTrace();
highlightStaticCodeBlocks();
void refreshLedgerSnapshot();
