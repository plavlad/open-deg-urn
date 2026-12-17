// Simplified UI controller: Login/Register -> Vote -> Global Urn Hash -> Admin Mode.

const ADMIN_TOKEN_KEY = "deg_urn_admin_token_v2";
const VOTER_SESSION_KEY = "deg_urn_voter_session_v2";

const DEMO_PASS_HINTS = {
  ivanov: "1111",
  petrova: "2222",
  sidorov: "3333",
  kuznetsova: "4444",
  smirnov: "5555",
  novikova: "6666",
  fedorov: "7777",
  popova: "8888",
};

const state = {
  election: null,
  ledger: null,
  voters: [],
  voterSession: null, // { login, full_name, passcode, has_voted, lastReceipt }
  adminToken: sessionStorage.getItem(ADMIN_TOKEN_KEY) || "",
  viewMode: "auth", // "auth" | "vote" | "admin-login" | "admin-panel"
};

const $ = (id) => document.getElementById(id);

function shortHex(hex, left = 10, right = 8) {
  if (!hex || hex.length <= left + right + 3) return hex || "—";
  return `${hex.slice(0, left)}...${hex.slice(-right)}`;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function apiJson(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
  return data;
}

function restoreVoterSession() {
  try {
    const raw = sessionStorage.getItem(VOTER_SESSION_KEY);
    state.voterSession = raw ? JSON.parse(raw) : null;
  } catch {
    state.voterSession = null;
  }
}

function saveVoterSession(sess) {
  state.voterSession = sess;
  if (sess) sessionStorage.setItem(VOTER_SESSION_KEY, JSON.stringify(sess));
  else sessionStorage.removeItem(VOTER_SESSION_KEY);
}

function determineViewMode() {
  if (state.adminToken) return "admin-panel";
  if (state.viewMode === "admin-login") return "admin-login";
  if (state.voterSession) return "vote";
  return "auth";
}

async function refreshAll() {
  const [ledger, votersData] = await Promise.all([
    apiJson("/api/ledger/export"),
    apiJson("/api/auth/voters"),
  ]);
  state.ledger = ledger;
  state.election = ledger.election;
  state.voters = votersData.voters;

  // Sync voter's has_voted status with server
  if (state.voterSession) {
    const fresh = state.voters.find((v) => v.login === state.voterSession.login);
    if (fresh) {
      state.voterSession.has_voted = fresh.has_voted;
      saveVoterSession(state.voterSession);
    }
  }

  state.viewMode = determineViewMode();
  renderAll();
  if (state.viewMode === "admin-panel") {
    await loadAdminPanel();
  }
}

function renderAll() {
  const el = state.election;
  const ledger = state.ledger;

  // Header & status
  $("election-title").textContent = el.title;
  const badge = $("status-badge");
  if (el.status === "OPEN") {
    badge.className = "status-tag ok";
    badge.textContent = "Голосование открыто";
  } else {
    badge.className = "status-tag info";
    badge.textContent = "Итоги подведены";
  }

  // Global Urn Hash Banner
  $("global-urn-hash").textContent = ledger.computed_merkle_root;
  $("global-urn-count").textContent = String(ledger.ballots.length);

  // Header buttons
  if (state.adminToken) {
    $("session-label").style.display = "inline";
    $("session-label").textContent = "Админ (admin)";
    $("btn-open-admin").style.display = "none";
    $("btn-logout").style.display = "inline-block";
  } else if (state.voterSession) {
    $("session-label").style.display = "inline";
    $("session-label").textContent = `${state.voterSession.full_name} (${state.voterSession.login})`;
    $("btn-open-admin").style.display = "inline-block";
    $("btn-logout").style.display = "inline-block";
  } else {
    $("session-label").style.display = "none";
    $("btn-open-admin").style.display = "inline-block";
    $("btn-logout").style.display = "none";
  }

  // Switch active screen
  $("view-auth").style.display = state.viewMode === "auth" ? "block" : "none";
  $("view-vote").style.display = state.viewMode === "vote" ? "block" : "none";
  $("view-admin-login").style.display = state.viewMode === "admin-login" ? "block" : "none";
  $("view-admin-panel").style.display = state.viewMode === "admin-panel" ? "block" : "none";

  renderDemoChips();
  renderVoteScreen();
}

function renderDemoChips() {
  const wrap = $("demo-voter-chips");
  wrap.innerHTML = "";
  if (!state.voters.length) {
    wrap.innerHTML = `<span class="muted">Пользователей в базе пока нет. Создайте первого на вкладке «Создать пользователя».</span>`;
    return;
  }
  for (const v of state.voters) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `chip ${v.has_voted ? "voted" : ""}`;
    btn.textContent = `${v.login}${v.has_voted ? " ✓" : ""}`;
    btn.onclick = () => {
      $("login-username").value = v.login;
      $("login-password").value = DEMO_PASS_HINTS[v.login] || "";
      $("login-error").textContent = "";
    };
    wrap.appendChild(btn);
  }
}

function renderVoteScreen() {
  const sess = state.voterSession;
  if (!sess) return;

  $("voter-greeting").textContent = `Избиратель: ${sess.full_name}`;
  const candWrap = $("candidate-list");
  if (!candWrap.dataset.rendered) {
    candWrap.innerHTML = state.election.candidates
      .map(
        (c) => `
      <label class="candidate-option">
        <input type="radio" name="candidate" value="${c.id}" ${c.id === 0 ? "checked" : ""} />
        <div>
          <div class="candidate-name">${escapeHtml(c.name)}</div>
          <div class="candidate-meta">${c.program ? `${escapeHtml(c.party)}, ${escapeHtml(c.program)}` : escapeHtml(c.party)}</div>
        </div>
      </label>`
      )
      .join("");
    candWrap.dataset.rendered = "1";
  }

  const closed = state.election.status !== "OPEN";
  if (sess.has_voted || closed) {
    $("vote-form-area").style.display = "none";
    $("already-voted-area").style.display = "block";
    if (sess.lastReceipt) {
      $("receipt-details").style.display = "block";
      $("already-voted-no-receipt").style.display = "none";
      $("my-ballot-hash").value = sess.lastReceipt.ballot_hash;
      $("my-ballot-secret").value = JSON.stringify(sess.lastReceipt.randomnessList);
    } else {
      $("receipt-details").style.display = "none";
      $("already-voted-no-receipt").style.display = "block";
      if (closed && !sess.has_voted) {
        $("already-voted-no-receipt").textContent = "Голосование уже закрыто и итоги подведены.";
      }
    }
  } else {
    $("vote-form-area").style.display = "block";
    $("already-voted-area").style.display = "none";
  }
}

async function handleVoterLogin() {
  $("login-error").textContent = "";
  const login = $("login-username").value.trim();
  const passcode = $("login-password").value;
  try {
    const res = await apiJson("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ login, passcode }),
    });
    saveVoterSession({ ...res, passcode, lastReceipt: null });
    state.viewMode = "vote";
    renderAll();
  } catch (err) {
    $("login-error").textContent = err.message;
  }
}

async function handleVoterRegister() {
  $("register-error").textContent = "";
  const login = $("reg-username").value.trim();
  const full_name = $("reg-fullname").value.trim();
  const passcode = $("reg-password").value;
  try {
    await apiJson("/api/auth/register", {
      method: "POST",
      body: JSON.stringify({ login, full_name, passcode }),
    });
    const res = await apiJson("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ login, passcode }),
    });
    saveVoterSession({ ...res, passcode, lastReceipt: null });
    $("reg-username").value = "";
    $("reg-fullname").value = "";
    $("reg-password").value = "";
    await refreshAll();
  } catch (err) {
    $("register-error").textContent = err.message;
  }
}

function getSelectedCandidateIndex() {
  const checked = document.querySelector('input[name="candidate"]:checked');
  return checked ? Number(checked.value) : 0;
}

async function handleBenalohCheck() {
  const choiceIdx = getSelectedCandidateIndex();
  const { ballot, randomnessList } = await window.DegCrypto.createEncryptedBallot(
    state.election.election_id,
    state.election.election_pk_hex,
    state.election.candidates.length,
    choiceIdx
  );
  const openedIdx = window.DegCrypto.verifyBallotWithRandomness(
    ballot,
    state.election.election_pk_hex,
    randomnessList
  );
  const box = $("benaloh-msg");
  box.style.display = "block";
  box.innerHTML = `Пробное шифрование проверено (аннулировано): в шифротексте <span class="mono">${shortHex(ballot.ballot_hash, 10, 8)}</span> зафиксирован <strong>${escapeHtml(state.election.candidates[openedIdx].name)}</strong>.`;
}

async function handleCastVote() {
  $("vote-error").textContent = "";
  const sess = state.voterSession;
  if (!sess) return;
  const btn = $("btn-cast-vote");
  btn.disabled = true;
  btn.textContent = "Шифруем и отправляем...";

  try {
    const choiceIdx = getSelectedCandidateIndex();
    const tokenHex = window.DegCrypto.scalarToHex(window.DegCrypto.randomScalar());
    const { mTildeHex, blindingFactor } = await window.DegCrypto.blindToken(
      tokenHex,
      state.election.rsa_n_hex,
      state.election.rsa_e_hex
    );

    const signRes = await apiJson("/api/auth/blind-sign", {
      method: "POST",
      body: JSON.stringify({
        login: sess.login,
        passcode: sess.passcode,
        blinded_message_hex: mTildeHex,
      }),
    });

    const tokenSigHex = window.DegCrypto.unblindSignature(
      signRes.blinded_signature_hex,
      blindingFactor,
      state.election.rsa_n_hex
    );

    const { ballot, randomnessList } = await window.DegCrypto.createEncryptedBallot(
      state.election.election_id,
      state.election.election_pk_hex,
      state.election.candidates.length,
      choiceIdx
    );

    await apiJson("/api/urn/cast", {
      method: "POST",
      body: JSON.stringify({
        ballot,
        token_hex: tokenHex,
        token_signature_hex: tokenSigHex,
      }),
    });

    sess.has_voted = true;
    sess.lastReceipt = { ballot_hash: ballot.ballot_hash, randomnessList };
    saveVoterSession(sess);
    await refreshAll();
  } catch (err) {
    $("vote-error").textContent = err.message;
  } finally {
    btn.disabled = false;
    btn.textContent = "Проголосовать";
  }
}

async function handleVerifyHash() {
  const hash = $("check-hash-input").value.trim().toLowerCase();
  const secretRaw = $("check-secret-input").value.trim();
  const out = $("hash-check-result");
  if (!hash) {
    out.innerHTML = `<div class="notice fail">Введите хэш-код бюллетеня.</div>`;
    return;
  }
  try {
    const data = await apiJson(`/api/urn/ballot/${encodeURIComponent(hash)}`);
    const rootExpected = data.latest_snapshot ? data.latest_snapshot.merkle_root : data.computed_merkle_root;
    const merkleOk = await window.DegCrypto.verifyMerkleInclusion(
      window.DegCrypto.hexToBytes(data.ballot_hash),
      data.position,
      data.total,
      data.inclusion_proof,
      rootExpected
    );
    const zkpRes = await window.DegCrypto.verifyBallotZkp(
      data.ballot,
      state.election.election_id,
      state.election.election_pk_hex,
      state.election.candidates.length
    );

    let choiceHtml = `<div class="muted" style="margin-top:4px;">Кандидат по публичному хэшу не раскрывается (тайна голосования).</div>`;
    if (secretRaw) {
      try {
        const rArr = JSON.parse(secretRaw);
        const idx = window.DegCrypto.verifyBallotWithRandomness(data.ballot, state.election.election_pk_hex, rArr);
        if (idx !== null) {
          choiceHtml = `<div style="margin-top:6px; color:var(--ok); font-weight:600;">По личному секретному коду подтверждён выбор: ${escapeHtml(state.election.candidates[idx].name)}.</div>`;
        } else {
          choiceHtml = `<div style="margin-top:6px; color:var(--err); font-weight:600;">Личный секретный код не подходит к этому хэшу.</div>`;
        }
      } catch {
        choiceHtml = `<div style="margin-top:6px; color:var(--err); font-weight:600;">Некорректный формат секретного кода.</div>`;
      }
    }

    const ok = merkleOk && zkpRes.ok;
    out.innerHTML = `
      <div class="notice ${ok ? "ok" : "fail"}">
        <strong>${ok ? "Бюллетень найден в общей урне и вошёл в общий хэш выборов" : "Нарушена проверка бюллетеня"}</strong>
        <div class="muted tnum" style="margin-top:4px;">Позиция ${data.position + 1} из ${data.total}, ZKP: ${zkpRes.ok ? "OK" : escapeHtml(zkpRes.reason)}</div>
        ${choiceHtml}
      </div>
    `;
  } catch (err) {
    out.innerHTML = `<div class="notice fail"><strong>Не найдено в урне:</strong> ${escapeHtml(err.message)}</div>`;
  }
}

// --- Admin Mode ---
async function loadAdminPanel() {
  try {
    const data = await apiJson("/api/admin/hash-impacts", {
      headers: { "X-Admin-Token": state.adminToken },
    });
    renderAdminPanel(data);
  } catch {
    state.adminToken = "";
    sessionStorage.removeItem(ADMIN_TOKEN_KEY);
    state.viewMode = determineViewMode();
    renderAll();
  }
}

function renderAdminPanel(data) {
  // Hashes & their impact on global urn hash
  const tbody = $("admin-hashes-body");
  if (!data.hash_impacts.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted">В урне пока нет голосов.</td></tr>`;
  } else {
    tbody.innerHTML = data.hash_impacts
      .map((item) => {
        const m = item.merkle_impact;
        const av = item.avalanche_simulation;
        return `
        <tr>
          <td class="mono tnum">#${item.seq_index + 1}<br/><span class="muted">${escapeHtml(item.created_at.slice(11, 19))}</span></td>
          <td class="mono">
            ${escapeHtml(item.ballot_hash)}
            <div style="margin-top:6px;">
              <span class="status-tag ${item.zkp_valid ? "ok" : "err"}">${item.zkp_valid ? "ZKP: OK" : "ZKP: Ошибка"}</span>
            </div>
            <div id="av-${item.seq_index}" class="avalanche-box" style="display:none;">
              <strong>При изменении 1 бита этого хэша:</strong><br/>
              Честный общий хэш: <span style="color:var(--ok);">${shortHex(av.actual_current_root, 12, 10)}</span><br/>
              Сломанный общий хэш: <span style="color:var(--err);">${shortHex(av.forged_current_root, 12, 10)}</span>
            </div>
          </td>
          <td class="mono">
            <span class="muted">До:</span> ${shortHex(m.root_before, 10, 8)}<br/>
            <span style="color:var(--ok); font-weight:600;">После: ${shortHex(m.root_after, 10, 8)}</span>
          </td>
          <td><span class="muted">Зашифрован<br/>(тайна выбора)</span></td>
          <td><button class="warn-btn sm btn-av" type="button" data-seq="${item.seq_index}">Тест подмены</button></td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll(".btn-av").forEach((btn) => {
      btn.onclick = () => {
        const box = $(`av-${btn.dataset.seq}`);
        box.style.display = box.style.display === "none" ? "block" : "none";
      };
    });
  }

  // Voters table (no ballot hash link!)
  if (!data.voters || !data.voters.length) {
    $("admin-voters-body").innerHTML = `<tr><td colspan="4" class="muted">Пользователей нет (база данных пуста).</td></tr>`;
  } else {
    $("admin-voters-body").innerHTML = data.voters
      .map(
        (v) => `
      <tr>
        <td class="mono">${escapeHtml(v.login)}</td>
        <td>${escapeHtml(v.full_name)}</td>
        <td>${v.has_voted ? `<span class="status-tag ok">Проголосовал</span>` : `<span class="status-tag warn">Не голосовал</span>`}</td>
        <td class="muted">${escapeHtml(v.voted_at || "—")}</td>
      </tr>`
      )
      .join("");
  }

  // Tally if already closed
  const tally = state.ledger?.tally;
  const tallyBox = $("admin-tally-box");
  if (tally) {
    const total = tally.counts.reduce((a, b) => a + b, 0) || 1;
    tallyBox.innerHTML = `
      <h4 style="margin:8px 0;">Опубликованные итоги (привязаны к общему хэшу ${shortHex(tally.merkle_root, 10, 8)}):</h4>
      ${state.election.candidates
        .map((c, idx) => {
          const cnt = tally.counts[idx] ?? 0;
          const pct = Math.round((cnt / total) * 100);
          return `
          <div class="bar-row">
            <div class="bar-header"><span>${escapeHtml(c.name)}</span><span><strong>${cnt}</strong> (${pct}%)</span></div>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
          </div>`;
        })
        .join("")}
    `;
  } else {
    tallyBox.innerHTML = "";
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  restoreVoterSession();

  $("tab-login-mode").onclick = () => {
    $("tab-login-mode").classList.add("active");
    $("tab-register-mode").classList.remove("active");
    $("pane-login").style.display = "block";
    $("pane-register").style.display = "none";
  };
  $("tab-register-mode").onclick = () => {
    $("tab-register-mode").classList.add("active");
    $("tab-login-mode").classList.remove("active");
    $("pane-register").style.display = "block";
    $("pane-login").style.display = "none";
  };

  $("pane-login").onsubmit = (e) => {
    e.preventDefault();
    handleVoterLogin();
  };
  $("pane-register").onsubmit = (e) => {
    e.preventDefault();
    handleVoterRegister();
  };
  $("form-hash-check").onsubmit = (e) => {
    e.preventDefault();
    handleVerifyHash();
  };
  $("form-admin-login").onsubmit = async (e) => {
    e.preventDefault();
    $("admin-error").textContent = "";
    try {
      const res = await apiJson("/api/admin/login", {
        method: "POST",
        body: JSON.stringify({
          login: $("admin-login").value,
          password: $("admin-password").value,
        }),
      });
      state.adminToken = res.token;
      sessionStorage.setItem(ADMIN_TOKEN_KEY, res.token);
      state.viewMode = "admin-panel";
      await refreshAll();
    } catch (err) {
      $("admin-error").textContent = err.message;
    }
  };

  $("btn-cast-vote").onclick = handleCastVote;
  $("btn-benaloh-check").onclick = handleBenalohCheck;

  $("btn-copy-hash").onclick = async () => {
    const val = $("my-ballot-hash").value;
    if (navigator.clipboard && val) await navigator.clipboard.writeText(val);
    $("btn-copy-hash").textContent = "Скопировано ✓";
    setTimeout(() => ($("btn-copy-hash").textContent = "Скопировать"), 1500);
  };

  $("btn-check-my-hash").onclick = () => {
    $("hash-check-drawer").style.display = "block";
    $("check-hash-input").value = $("my-ballot-hash").value;
    handleVerifyHash();
  };

  $("btn-toggle-check").onclick = () => {
    const d = $("hash-check-drawer");
    d.style.display = d.style.display === "none" ? "block" : "none";
  };

  $("btn-open-admin").onclick = () => {
    state.viewMode = "admin-login";
    $("admin-error").textContent = "";
    renderAll();
  };
  $("btn-admin-cancel").onclick = () => {
    state.viewMode = state.voterSession ? "vote" : "auth";
    renderAll();
  };

  $("btn-logout").onclick = () => {
    if (state.adminToken) {
      state.adminToken = "";
      sessionStorage.removeItem(ADMIN_TOKEN_KEY);
    } else {
      saveVoterSession(null);
    }
    state.viewMode = determineViewMode();
    renderAll();
  };

  $("btn-admin-tally").onclick = async () => {
    try {
      await apiJson("/api/urn/close-tally", { method: "POST", body: JSON.stringify({}) });
      await refreshAll();
    } catch (err) {
      alert(err.message);
    }
  };

  $("btn-admin-audit").onclick = async () => {
    const report = await window.DegCrypto.verifyFullLedgerClient(state.ledger, null);
    $("admin-audit-box").innerHTML = `
      <div class="notice ${report.valid ? "ok" : "fail"}">
        <strong>${report.valid ? "Вся урна проверена: подмен не обнаружено" : "Обнаружены нарушения целостности"}</strong>
        <ul style="margin:6px 0 0; padding-left:18px;">
          ${report.checks.map((c) => `<li>${c.ok ? "OK" : "Ошибка"}: ${escapeHtml(c.name)}</li>`).join("")}
        </ul>
      </div>
    `;
  };

  $("btn-admin-reset").onclick = async () => {
    await apiJson("/api/demo/reset", { method: "POST" });
    sessionStorage.removeItem(ADMIN_TOKEN_KEY);
    saveVoterSession(null);
    state.adminToken = "";
    state.viewMode = "auth";
    $("admin-audit-box").innerHTML = "";
    await refreshAll();
  };

  $("btn-admin-wipe").onclick = async () => {
    if (!confirm("Удалить ВСЕХ пользователей и ВСЕ голоса из базы данных до нуля?")) return;
    try {
      const res = await apiJson("/api/admin/wipe-db", {
        method: "POST",
        headers: { "X-Admin-Token": state.adminToken },
      });
      state.adminToken = res.token;
      sessionStorage.setItem(ADMIN_TOKEN_KEY, res.token);
      saveVoterSession(null);
      $("admin-audit-box").innerHTML = `<div class="notice ok"><strong>${escapeHtml(res.message)}</strong></div>`;
      await refreshAll();
    } catch (err) {
      alert(err.message);
    }
  };

  await refreshAll();
});
