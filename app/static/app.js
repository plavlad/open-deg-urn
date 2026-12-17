// Frontend controller for Open DEG Urn monitoring & verification.

const OBSERVER_STORAGE_KEY = "deg_urn_pinned_observer_snapshot_v1";
const ADMIN_TOKEN_KEY = "deg_urn_admin_session_token_v1";

const state = {
  election: null,
  ledger: null,
  voters: [],
  selectedSeq: null,
  lastBallotHash: "",
  adminToken: sessionStorage.getItem(ADMIN_TOKEN_KEY) || "",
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

function logVote(msg) {
  const box = $("vote-log");
  const ts = new Date().toLocaleTimeString("ru-RU");
  box.textContent += `\n[${ts}] ${msg}`;
  box.scrollTop = box.scrollHeight;
}

async function apiJson(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `HTTP ${res.status}`);
  }
  return data;
}

function getPinnedSnapshot() {
  try {
    const raw = localStorage.getItem(OBSERVER_STORAGE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function savePinnedSnapshot(snap) {
  localStorage.setItem(OBSERVER_STORAGE_KEY, JSON.stringify(snap));
  renderObserverKpi();
}

function renderObserverKpi() {
  const pinned = getPinnedSnapshot();
  if (!pinned || (state.election && pinned.election_id && pinned.election_id !== state.election.election_id)) {
    $("kpi-observer").textContent = "Не закреплён";
    $("kpi-observer-sub").textContent = "Нажмите «Закрепить снимок» во вкладке 2";
    return;
  }
  $("kpi-observer").textContent = `${pinned.ballot_count} зап.`;
  $("kpi-observer-sub").textContent = `Root: ${shortHex(pinned.merkle_root, 10, 8)} (ID #${pinned.id})`;
}

async function refreshAll() {
  const [ledger, votersData, contours] = await Promise.all([
    apiJson("/api/ledger/export"),
    apiJson("/api/auth/voters"),
    apiJson("/api/architecture/contours"),
  ]);
  state.ledger = ledger;
  state.election = ledger.election;
  state.voters = votersData.voters;

  renderHeaderAndKpis();
  renderVotersAndCandidates();
  renderOpenBank(contours);
  renderTallyTab();
  if (state.adminToken) {
    await loadAdminDashboard();
  } else {
    renderAdminAuthState();
  }
}

function renderHeaderAndKpis() {
  const el = state.election;
  const ledger = state.ledger;
  $("election-subtitle").textContent = el.title;

  const badge = $("status-badge");
  if (el.status === "OPEN") {
    badge.className = "badge ok";
    badge.textContent = "ГОЛОСОВАНИЕ ОТКРЫТО";
  } else {
    badge.className = "badge info";
    badge.textContent = "ГОЛОСОВАНИЕ ЗАКРЫТО · ИТОГИ";
  }

  const banner = $("tamper-banner");
  if (el.tamper_active) {
    banner.classList.add("visible");
    $("tamper-banner-text").textContent = `Режим: ${el.tamper_active.tamper_kind}. Независимая проверка выявит нарушение целостности.`;
  } else {
    banner.classList.remove("visible");
  }

  const votedCount = state.voters.filter((v) => v.has_voted).length;
  $("kpi-count").textContent = `${ledger.ballots.length}`;
  $("kpi-voters-voted").textContent = `Отмечено в ЛК (без связи с урной): ${votedCount} из ${state.voters.length}`;

  const latest = ledger.latest_snapshot;
  $("kpi-root").textContent = shortHex(ledger.computed_merkle_root, 14, 10);
  if (latest && latest.merkle_root === ledger.computed_merkle_root && latest.ballot_count === ledger.ballots.length) {
    $("kpi-root-status").innerHTML = `<span style="color:#86efac;">Совпадает со снимком #${latest.id}</span>`;
  } else {
    $("kpi-root-status").innerHTML = `<span style="color:#fca5a5;">РАСХОЖДЕНИЕ со снимком!</span>`;
  }

  $("kpi-pk").textContent = shortHex(el.election_pk_hex, 12, 10);
  $("kpi-threshold").textContent = `Порог: ${el.threshold} из ${el.trustees.length} хранителей`;

  renderObserverKpi();
}

function renderVotersAndCandidates() {
  const chips = $("voter-chips");
  chips.innerHTML = "";
  const passMap = {
    ivanov: "1111", petrova: "2222", sidorov: "3333", kuznetsova: "4444",
    smirnov: "5555", novikova: "6666", fedorov: "7777", popova: "8888",
  };
  for (const v of state.voters) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `chip ${v.has_voted ? "voted" : ""}`;
    btn.textContent = `${v.full_name.split(" ")[0]} (${v.login})${v.has_voted ? " ✓" : ""}`;
    btn.onclick = () => {
      $("auth-login").value = v.login;
      $("auth-passcode").value = passMap[v.login] || "";
    };
    chips.appendChild(btn);
  }

  // Prefill first unvoted voter if login field is empty
  if (!$("auth-login").value) {
    const firstUnvoted = state.voters.find((v) => !v.has_voted);
    if (firstUnvoted) {
      $("auth-login").value = firstUnvoted.login;
      $("auth-passcode").value = passMap[firstUnvoted.login] || "";
    }
  }

  const candWrap = $("candidate-list");
  if (!candWrap.dataset.rendered) {
    candWrap.innerHTML = "";
    for (const c of state.election.candidates) {
      const lbl = document.createElement("label");
      lbl.className = "candidate-option";
      lbl.innerHTML = `
        <input type="radio" name="candidate" value="${c.id}" ${c.id === 0 ? "checked" : ""} style="width:auto;margin-top:4px;" />
        <div>
          <div style="font-weight:600;">${escapeHtml(c.name)}</div>
          <div class="muted" style="font-size:0.8rem;">${escapeHtml(c.party)} — ${escapeHtml(c.program)}</div>
        </div>
      `;
      candWrap.appendChild(lbl);
    }
    candWrap.dataset.rendered = "1";
  }

  const closed = state.election.status !== "OPEN";
  $("btn-cast-vote").disabled = closed;
  $("btn-benaloh").disabled = closed;
}

function getSelectedCandidateIndex() {
  const checked = document.querySelector('input[name="candidate"]:checked');
  return checked ? Number(checked.value) : 0;
}

async function handleBenalohChallenge() {
  const choiceIdx = getSelectedCandidateIndex();
  const cand = state.election.candidates[choiceIdx];
  const box = $("benaloh-result");
  box.style.display = "block";
  box.textContent = "Генерация тестового бюллетеня и ZKP...";

  const { ballot, randomnessList } = await window.DegCrypto.createEncryptedBallot(
    state.election.election_id,
    state.election.election_pk_hex,
    state.election.candidates.length,
    choiceIdx
  );
  const zkpRes = await window.DegCrypto.verifyBallotZkp(
    ballot,
    state.election.election_id,
    state.election.election_pk_hex,
    state.election.candidates.length
  );
  const openedIdx = window.DegCrypto.verifyBallotWithRandomness(
    ballot,
    state.election.election_pk_hex,
    randomnessList
  );

  logVote(`Benaloh-аудит: тестовый бюллетень ${shortHex(ballot.ballot_hash)} проверен и аннулирован. Внутри обнаружен кандидат #${openedIdx}.`);
  box.innerHTML = `
    <strong>Benaloh Challenge пройден (тестовый бюллетень аннулирован и не отправлен в урну):</strong><br/>
    Хэш пробного шифротекста: <span class="mono">${shortHex(ballot.ballot_hash, 16, 12)}</span><br/>
    ZKP валидность: <strong>${zkpRes.ok ? "OK" : "FAIL"}</strong> ·
    Раскрытый в аудите вариант: <strong>${escapeHtml(state.election.candidates[openedIdx]?.name || "?")}</strong> (ожидался: ${escapeHtml(cand.name)}).<br/>
    <span class="muted">Случайный фактор <code>r</code> тестового бюллетеня отброшен. Для реального голосования будет сгенерирован новый свежий <code>r</code>.</span>
  `;
}

async function handleCastVote() {
  const login = $("auth-login").value.trim();
  const passcode = $("auth-passcode").value.trim();
  if (!login || !passcode) {
    alert("Укажите логин и код доступа избирателя в Контуре 1");
    return;
  }
  const choiceIdx = getSelectedCandidateIndex();
  const btn = $("btn-cast-vote");
  btn.disabled = true;
  $("vote-log").textContent = "Запуск клиентской криптографической процедуры...";

  try {
    // Step 1: Client generates random anonymous token and blinds it with RSA public key
    const tokenHex = window.DegCrypto.scalarToHex(window.DegCrypto.randomScalar());
    logVote(`1/5 Генерация анонимного 256-бит токена и ослепление RSA (сервер ЛК его не видит)...`);
    const { mTildeHex, blindingFactor } = await window.DegCrypto.blindToken(
      tokenHex,
      state.election.rsa_n_hex,
      state.election.rsa_e_hex
    );

    // Step 2: Request blind signature from Contour 1 (Mock ESIA)
    logVote(`2/5 Запрос слепой подписи в ЛК (Контур 1 проверяет право голоса и ставит has_voted=1)...`);
    const signRes = await apiJson("/api/auth/blind-sign", {
      method: "POST",
      body: JSON.stringify({ login, passcode, blinded_message_hex: mTildeHex }),
    });

    // Step 3: Unblind signature locally
    const tokenSigHex = window.DegCrypto.unblindSignature(
      signRes.blinded_signature_hex,
      blindingFactor,
      state.election.rsa_n_hex
    );
    logVote(`3/5 Снятие ослепляющего множителя локально: получена чистая подпись без привязки к ЛК.`);

    // Step 4: Encrypt ballot + build ZKP locally
    logVote(`4/5 Шифрование Exponential ElGamal (secp256k1) + генерация OR-ZKP и Sum-to-1 ZKP...`);
    const { ballot, randomnessList } = await window.DegCrypto.createEncryptedBallot(
      state.election.election_id,
      state.election.election_pk_hex,
      state.election.candidates.length,
      choiceIdx
    );

    // Step 5: Cast to Electronic Urn (Contour 2)
    logVote(`5/5 Отправка обезличенного бюллетеня в урну: хэш ${shortHex(ballot.ballot_hash, 12, 8)}...`);
    const castRes = await apiJson("/api/urn/cast", {
      method: "POST",
      body: JSON.stringify({
        ballot,
        token_hex: tokenHex,
        token_signature_hex: tokenSigHex,
      }),
    });

    logVote(`УСПЕХ! Запись #${castRes.seq_index} включена в Merkle Root ${shortHex(castRes.merkle_root, 12, 8)}.`);

    state.lastBallotHash = castRes.ballot_hash;
    $("vote-receipt").style.display = "block";
    $("receipt-hash").value = castRes.ballot_hash;
    $("receipt-secret").value = JSON.stringify(randomnessList);
    $("verify-hash-input").value = castRes.ballot_hash;
    $("verify-secret-input").value = JSON.stringify(randomnessList);

    await refreshAll();
  } catch (err) {
    logVote(`ОШИБКА: ${err.message}`);
    alert(err.message);
  } finally {
    btn.disabled = state.election?.status !== "OPEN";
  }
}

// --- SVG Merkle Tree Builder (matches RFC 6962 structure) ---
async function buildMerkleTreeVisual(ballots, highlightedSeq) {
  const wrap = $("merkle-viz");
  const n = ballots.length;
  if (n === 0) {
    wrap.innerHTML = `<div class="muted">Урна пуста. Отправьте первый бюллетень, чтобы увидеть дерево Меркла.</div>`;
    return;
  }

  let nextId = 1;
  async function buildNode(slice, startIdx) {
    const id = nextId++;
    if (slice.length === 1) {
      const leafHash = await crypto.subtle.digest(
        "SHA-256",
        new Uint8Array([0x00, ...window.DegCrypto.hexToBytes(slice[0].ballot_hash)])
      );
      return {
        id,
        hashHex: window.DegCrypto.bytesToHex(new Uint8Array(leafHash)),
        label: `#${slice[0].seq_index}`,
        ballotHash: slice[0].ballot_hash,
        seqIndex: slice[0].seq_index,
        isLeaf: true,
        containsHighlight: slice[0].seq_index === highlightedSeq,
        children: [],
      };
    }
    let k = 1;
    while ((k << 1) < slice.length) k <<= 1;
    const left = await buildNode(slice.slice(0, k), startIdx);
    const right = await buildNode(slice.slice(k), startIdx + k);
    const combined = new Uint8Array([
      0x01,
      ...window.DegCrypto.hexToBytes(left.hashHex),
      ...window.DegCrypto.hexToBytes(right.hashHex),
    ]);
    const h = await crypto.subtle.digest("SHA-256", combined);
    return {
      id,
      hashHex: window.DegCrypto.bytesToHex(new Uint8Array(h)),
      label: `${slice.length} зап.`,
      isLeaf: false,
      containsHighlight: left.containsHighlight || right.containsHighlight,
      children: [left, right],
    };
  }

  const root = await buildNode(ballots, 0);

  // Assign (x, y) layout
  let leafX = 0;
  function layout(node, depth) {
    node.depth = depth;
    if (node.children.length === 0) {
      node.x = leafX * 124 + 70;
      leafX++;
    } else {
      layout(node.children[0], depth + 1);
      layout(node.children[1], depth + 1);
      node.x = (node.children[0].x + node.children[1].x) / 2;
    }
  }
  layout(root, 0);

  function maxDepth(node) {
    if (!node.children.length) return node.depth;
    return Math.max(maxDepth(node.children[0]), maxDepth(node.children[1]));
  }
  const md = maxDepth(root);
  const width = Math.max(640, leafX * 124 + 40);
  const height = (md + 1) * 76 + 34;

  const edges = [];
  const nodes = [];
  function collect(node) {
    const y = node.depth * 74 + 34;
    node.y = y;
    for (const ch of node.children) {
      collect(ch);
      const onPath = node.containsHighlight && ch.containsHighlight;
      edges.push(
        `<line x1="${node.x}" y1="${y + 18}" x2="${ch.x}" y2="${ch.y - 18}" stroke="${onPath ? "#38bdf8" : "#334766"}" stroke-width="${onPath ? 2.6 : 1.5}" />`
      );
    }
    const isRoot = node.depth === 0;
    const fill = node.containsHighlight
      ? "#0d2b45"
      : isRoot
      ? "#0c281c"
      : "#162235";
    const stroke = node.containsHighlight
      ? "#38bdf8"
      : isRoot
      ? "#22c55e"
      : "#3b5278";
    const title = isRoot ? `ROOT: ${node.hashHex.slice(0, 10)}...` : `${node.label}: ${node.hashHex.slice(0, 8)}...`;
    nodes.push(`
      <g class="merkle-node" data-seq="${node.isLeaf ? node.seqIndex : ""}" style="cursor:${node.isLeaf ? "pointer" : "default"};">
        <rect x="${node.x - 54}" y="${y - 18}" width="108" height="36" rx="8" fill="${fill}" stroke="${stroke}" stroke-width="1.6" />
        <text x="${node.x}" y="${y - 2}" fill="#e2e8f0" font-size="10.5" font-weight="600" text-anchor="middle">${escapeHtml(isRoot ? "MERKLE ROOT" : node.label)}</text>
        <text x="${node.x}" y="${y + 11}" fill="#93c5fd" font-family="monospace" font-size="9.5" text-anchor="middle">${node.hashHex.slice(0, 12)}…</text>
        <title>${escapeHtml(title)}</title>
      </g>
    `);
  }
  collect(root);

  wrap.innerHTML = `<svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">${edges.join("")}${nodes.join("")}</svg>`;
  wrap.querySelectorAll(".merkle-node[data-seq]").forEach((g) => {
    const seqStr = g.getAttribute("data-seq");
    if (seqStr !== "") {
      g.onclick = () => {
        state.selectedSeq = Number(seqStr);
        renderOpenBank(null);
      };
    }
  });
}

function renderOpenBank(contours) {
  const ledger = state.ledger;
  buildMerkleTreeVisual(ledger.ballots, state.selectedSeq);

  const urnBody = $("urn-table-body");
  urnBody.innerHTML = "";
  for (const b of ledger.ballots) {
    const tr = document.createElement("tr");
    if (b.seq_index === state.selectedSeq) tr.className = "highlighted";
    const s0 = b.ballot.slots[0];
    tr.innerHTML = `
      <td class="mono">#${b.seq_index}</td>
      <td class="mono">${escapeHtml(shortHex(b.ballot_hash, 14, 10))}</td>
      <td class="mono">A₀=${escapeHtml(shortHex(s0.A, 8, 6))}<br/>B₀=${escapeHtml(shortHex(s0.B, 8, 6))}</td>
      <td class="muted">${escapeHtml(b.created_at)}</td>
      <td><button class="secondary sm btn-inspect-hash" data-hash="${escapeHtml(b.ballot_hash)}">Проверить</button></td>
    `;
    tr.onclick = (e) => {
      if (e.target.closest("button")) return;
      state.selectedSeq = b.seq_index;
      renderOpenBank(null);
    };
    urnBody.appendChild(tr);
  }
  urnBody.querySelectorAll(".btn-inspect-hash").forEach((btn) => {
    btn.onclick = () => {
      $("verify-hash-input").value = btn.getAttribute("data-hash");
      switchTab("verify");
      handleVerifySingleBallot();
    };
  });

  const snapBody = $("snapshots-table-body");
  snapBody.innerHTML = "";
  for (const s of [...ledger.snapshots].reverse()) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td class="mono">#${s.id}</td>
      <td>${s.ballot_count}</td>
      <td class="mono">${escapeHtml(shortHex(s.merkle_root, 12, 8))}</td>
      <td class="mono">${escapeHtml(shortHex(s.signature.s, 10, 6))}</td>
    `;
    snapBody.appendChild(tr);
  }

  if (contours) {
    $("contours-view").textContent = JSON.stringify(contours, null, 2);
  }
}

async function handleVerifySingleBallot() {
  const hash = $("verify-hash-input").value.trim().toLowerCase();
  const secretRaw = $("verify-secret-input").value.trim();
  const out = $("ballot-verify-result");
  if (!hash) {
    out.innerHTML = `<div class="check-item fail">Введите проверочный код (хэш бюллетеня).</div>`;
    return;
  }
  out.innerHTML = `<div class="muted">Проверка Merkle Inclusion Proof и ZKP в браузере...</div>`;

  try {
    const data = await apiJson(`/api/urn/ballot/${encodeURIComponent(hash)}`);
    const el = state.election;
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
      el.election_id,
      el.election_pk_hex,
      el.candidates.length
    );

    let sigOk = false;
    if (data.latest_snapshot) {
      const s = data.latest_snapshot;
      const canon = new TextEncoder().encode(
        JSON.stringify({
          ballot_count: s.ballot_count,
          created_at: s.created_at,
          election_id: el.election_id,
          merkle_root: s.merkle_root,
          prev_snapshot_hash: s.prev_snapshot_hash,
        })
      );
      sigOk = await window.DegCrypto.schnorrVerify(el.urn_sign_pk_hex, canon, s.signature);
    }

    let secretHtml = "";
    if (secretRaw) {
      try {
        const rArr = JSON.parse(secretRaw);
        const chosenIdx = window.DegCrypto.verifyBallotWithRandomness(data.ballot, el.election_pk_hex, rArr);
        if (chosenIdx !== null) {
          const cand = el.candidates[chosenIdx];
          secretHtml = `<div class="check-item ok"><strong>✓ Приватная проверка выбора:</strong><div>По вашему личному секрету <code>r_secret</code> в этом шифротексте зафиксирован кандидат: <strong>${escapeHtml(cand.name)}</strong>.</div></div>`;
        } else {
          secretHtml = `<div class="check-item fail"><strong>✗ Приватная проверка:</strong><div>Секрет <code>r_secret</code> не подходит к данному бюллетеню!</div></div>`;
        }
      } catch {
        secretHtml = `<div class="check-item fail"><strong>✗ Ошибка формата r_secret:</strong><div>Ожидается JSON-массив hex-строк.</div></div>`;
      }
    } else {
      secretHtml = `<div class="check-item"><strong>ℹ Тайна выбора сохранена:</strong><div>По одному лишь публичному хэшу кандидат не раскрывается.</div></div>`;
    }

    out.innerHTML = `
      <div class="check-list">
        <div class="check-item ${merkleOk ? "ok" : "fail"}">
          <strong>${merkleOk ? "✓" : "✗"} Вхождение в урну (Merkle Inclusion Proof):</strong>
          <div>Позиция #${data.position} из ${data.total} · Путь из ${data.inclusion_proof.length} хэшей · Корень: <span class="mono">${shortHex(rootExpected, 12, 8)}</span></div>
        </div>
        <div class="check-item ${zkpRes.ok ? "ok" : "fail"}">
          <strong>${zkpRes.ok ? "✓" : "✗"} Математическая валидность (ZKP):</strong>
          <div>${zkpRes.ok ? "Все OR-доказательства (0/1) и Sum-to-1 корректны" : escapeHtml(zkpRes.reason)}</div>
        </div>
        <div class="check-item ${sigOk ? "ok" : "fail"}">
          <strong>${sigOk ? "✓" : "✗"} Подпись снимка урны (Schnorr):</strong>
          <div>${sigOk ? "Подпись урны действительна" : "Подпись урны недействительна"}</div>
        </div>
        ${secretHtml}
      </div>
    `;
  } catch (err) {
    out.innerHTML = `<div class="check-item fail"><strong>✗ Бюллетень не найден или ошибка:</strong><div>${escapeHtml(err.message)}</div></div>`;
  }
}

function renderAuditReport(report, targetId = "full-audit-result") {
  const container = $(targetId);
  const headerClass = report.valid ? "ok" : "fail";
  const headerTitle = report.valid
    ? "АУДИТ ПРОЙДЕН: все криптографические инварианты соблюдены"
    : "ОБНАРУЖЕНО НАРУШЕНИЕ ЦЕЛОСТНОСТИ ИЛИ ФАЛЬСИФИКАЦИЯ";

  container.innerHTML = `
    <div class="check-item ${headerClass}">
      <strong>${report.valid ? "✓" : "✗"} ${headerTitle}</strong>
    </div>
    ${report.checks
      .map(
        (c) => `
      <div class="check-item ${c.ok ? "ok" : "fail"}">
        <strong>${c.ok ? "✓" : "✗"} ${escapeHtml(c.name)}:</strong>
        <div>${escapeHtml(c.detail)}</div>
      </div>`
      )
      .join("")}
  `;
}

async function runClientAudit(ledgerOverride = null, targetId = "full-audit-result") {
  const target = $(targetId);
  target.innerHTML = `<div class="muted">Выполняется полный пересчёт Merkle Tree, подписей и ZKP в браузере...</div>`;
  const ledger = ledgerOverride || (await apiJson("/api/ledger/export"));
  const pinned = getPinnedSnapshot();
  const pinnedValidForElection =
    pinned && pinned.election_id === ledger.election.election_id ? pinned : null;
  const report = await window.DegCrypto.verifyFullLedgerClient(ledger, pinnedValidForElection);
  renderAuditReport(report, targetId);
  return report;
}

function renderTallyTab() {
  const el = state.election;
  const wrap = $("trustees-checkboxes");
  if (!wrap.dataset.rendered) {
    wrap.innerHTML = el.trustees
      .map(
        (t, idx) => `
      <label style="display:flex; gap:8px; align-items:center; margin:6px 0; cursor:pointer; color:var(--text);">
        <input type="checkbox" class="trustee-cb" value="${t.trustee_index}" ${idx < el.threshold ? "checked" : ""} style="width:auto;" />
        <span><strong>${escapeHtml(t.name)}</strong> <span class="muted">(${escapeHtml(t.role)}) · PK: <span class="mono">${shortHex(t.public_key_hex, 8, 6)}</span></span></span>
      </label>`
      )
      .join("");
    wrap.dataset.rendered = "1";
  }

  const tally = state.ledger.tally;
  const bars = $("tally-bars");
  const proofsBox = $("tally-proofs-view");

  if (!tally) {
    bars.innerHTML = `<p class="muted">Голосование ещё открыто. Выберите минимум ${el.threshold} хранителей ключа и нажмите кнопку подсчёта.</p>`;
    proofsBox.textContent = "Итоги ещё не опубликованы.";
    return;
  }

  const total = tally.counts.reduce((a, b) => a + b, 0) || 1;
  bars.innerHTML = `
    <div class="muted" style="margin-bottom:10px;">
      Итог привязан к Merkle Root <span class="mono">${shortHex(tally.merkle_root, 12, 8)}</span> · Бюллетеней: <strong>${tally.ballot_count}</strong>
    </div>
    ${el.candidates
      .map((c, idx) => {
        const cnt = tally.counts[idx] ?? 0;
        const pct = Math.round((cnt / total) * 100);
        return `
        <div class="bar-row">
          <div class="bar-header">
            <span><strong>${escapeHtml(c.name)}</strong> <span class="muted">(${escapeHtml(c.party)})</span></span>
            <span><strong>${cnt}</strong> (${pct}%)</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
        </div>`;
      })
      .join("")}
  `;

  proofsBox.textContent = JSON.stringify(
    {
      merkle_root: tally.merkle_root,
      homomorphic_a_sums: tally.a_sums,
      homomorphic_b_sums: tally.b_sums,
      partial_decryptions_with_chaum_pedersen_dleq: tally.partials,
    },
    null,
    2
  );
}

function switchTab(tabName) {
  document.querySelectorAll(".tab-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${tabName}`);
  });
}

function renderAdminAuthState() {
  const loggedIn = Boolean(state.adminToken);
  $("admin-login-card").style.display = loggedIn ? "none" : "block";
  $("admin-dashboard").style.display = loggedIn ? "block" : "none";
}

async function loadAdminDashboard() {
  renderAdminAuthState();
  if (!state.adminToken) return;
  try {
    const data = await apiJson("/api/admin/hash-impacts", {
      headers: { "X-Admin-Token": state.adminToken },
    });
    renderAdminDashboard(data);
  } catch (err) {
    // Token invalid (e.g. after demo reset)
    state.adminToken = "";
    sessionStorage.removeItem(ADMIN_TOKEN_KEY);
    renderAdminAuthState();
  }
}

function renderAdminDashboard(data) {
  const s = data.summary;
  $("admin-summary-strip").innerHTML = `
    <div class="kpi-card">
      <div class="kpi-label">ЛК → Анонимные токены</div>
      <div class="kpi-value">${s.voters_voted_in_lk} / ${s.spent_anonymous_tokens}</div>
      <div class="kpi-sub">Всего избирателей в БД: ${s.voters_total}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Записей в урне</div>
      <div class="kpi-value">${s.ballots_in_urn}</div>
      <div class="kpi-sub">Статус: ${escapeHtml(data.status)}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Итоговый Merkle Root</div>
      <div class="kpi-value mono" style="font-size:0.86rem;">${shortHex(s.current_merkle_root, 12, 10)}</div>
      <div class="kpi-sub">Сформирован всеми ${s.ballots_in_urn} хэшами</div>
    </div>
  `;

  const list = $("admin-impacts-list");
  if (!data.hash_impacts.length) {
    list.innerHTML = `<div class="card"><div class="muted">Урна пуста — ни один хэш ещё не повлиял на состояние дерева и суммы.</div></div>`;
    return;
  }

  list.innerHTML = data.hash_impacts
    .map((item) => {
      const m = item.merkle_impact;
      const av = item.avalanche_simulation;
      const snap = m.snapshot;
      const snapText = snap
        ? `Снимок #${snap.snapshot_id} · ${snap.matches_step_root ? "подпись и корень совпадают" : "РАСХОЖДЕНИЕ корня со снимком!"}`
        : "Снимок для этого шага отсутствует (возможно, была подмена или удаление)";

      const slotRows = item.homomorphic_impact
        .map(
          (sl) => `
        <tr>
          <td><strong>${escapeHtml(sl.candidate_name)}</strong></td>
          <td class="mono">A=${shortHex(sl.ballot_A, 8, 6)}<br/>B=${shortHex(sl.ballot_B, 8, 6)}</td>
          <td class="mono">A<sub>sum</sub>: ${shortHex(sl.a_sum_before, 8, 6)}<br/>B<sub>sum</sub>: ${shortHex(sl.b_sum_before, 8, 6)}</td>
          <td class="mono" style="color:#86efac;">A<sub>sum</sub>: ${shortHex(sl.a_sum_after, 8, 6)}<br/>B<sub>sum</sub>: ${shortHex(sl.b_sum_after, 8, 6)}</td>
        </tr>`
        )
        .join("");

      const pathBadges = m.inclusion_path_to_current_root.length
        ? m.inclusion_path_to_current_root.map((h) => `<span class="badge info mono">${shortHex(h, 8, 6)}</span>`).join(" ")
        : `<span class="muted">единственный лист в дереве</span>`;

      return `
      <div class="impact-card">
        <div class="impact-header">
          <div>
            <span class="badge info">Запись #${item.seq_index}</span>
            <span class="badge ${item.zkp_valid ? "ok" : "err"}">${item.zkp_valid ? "ZKP: OK" : "ZKP: НАРУШЕНИЕ"}</span>
            <span class="muted" style="margin-left:6px;">${escapeHtml(item.created_at)}</span>
          </div>
          <button class="warn-btn sm btn-avalanche" data-seq="${item.seq_index}">Смоделировать изменение 1 бита этого хэша</button>
        </div>

        <div class="transition-box">
          <div class="muted">1. Хэш бюллетеня и лист дерева Меркла (тайна: ${escapeHtml(item.privacy_guarantee.selected_candidate)})</div>
          <div class="mono" style="margin-top:4px; word-break:break-all;">
            <strong>ballot_hash:</strong> ${escapeHtml(item.ballot_hash)}<br/>
            <strong>leaf_hash (0x00 || ballot_hash):</strong> ${escapeHtml(item.leaf_hash)}
          </div>
        </div>

        <div class="transition-box">
          <div class="muted">2. Влияние на общий Merkle Root урны (шаг ${m.count_before} → ${m.count_after} · ${escapeHtml(snapText)})</div>
          <div class="arrow-line mono">
            <span>До: ${shortHex(m.root_before, 14, 10)}</span>
            <span style="color:var(--accent); font-weight:700;">→</span>
            <span style="color:#86efac;">После: ${shortHex(m.root_after, 14, 10)}</span>
          </div>
          <div style="margin-top:8px;">
            <span class="muted">Соседние узлы в текущем дереве Меркла (путь до корня): </span>
            <div style="display:flex; flex-wrap:wrap; gap:6px; margin-top:4px;">${pathBadges}</div>
          </div>
        </div>

        <div class="transition-box">
          <div class="muted" style="margin-bottom:6px;">3. Алгебраическое влияние на общую гомоморфную сумму (без расшифровки голоса)</div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Слот кандидата</th>
                  <th>Вклад этого бюллетеня</th>
                  <th>Общая сумма ДО</th>
                  <th>Общая сумма ПОСЛЕ</th>
                </tr>
              </thead>
              <tbody>${slotRows}</tbody>
            </table>
          </div>
        </div>

        <div id="avalanche-${item.seq_index}" class="avalanche-box">
          <strong>Эффект лавины (при изменении всего 1 бита в записи #${item.seq_index}):</strong>
          <div class="mono" style="margin-top:6px; word-break:break-all;">
            Подменённый ballot_hash: ${escapeHtml(av.flipped_ballot_hash)}<br/>
            Новый leaf_hash: ${escapeHtml(av.forged_leaf_hash)}<br/>
            Честный Merkle Root: <span style="color:#86efac;">${escapeHtml(av.actual_current_root)}</span><br/>
            Сломанный Merkle Root: <span style="color:#fca5a5;">${escapeHtml(av.forged_current_root)}</span>
          </div>
          <div class="muted" style="margin-top:6px;">
            Вывод: изменение даже 1 бита одного голоса полностью перестраивает итоговый Merkle Root, делая невозможной незаметную правку урны.
          </div>
        </div>
      </div>`;
    })
    .join("");

  list.querySelectorAll(".btn-avalanche").forEach((btn) => {
    btn.onclick = () => {
      const box = $(`avalanche-${btn.dataset.seq}`);
      box.classList.toggle("visible");
    };
  });
}

document.addEventListener("DOMContentLoaded", async () => {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.onclick = () => switchTab(btn.dataset.tab);
  });

  $("btn-benaloh").onclick = handleBenalohChallenge;
  $("btn-cast-vote").onclick = handleCastVote;
  $("btn-goto-verify").onclick = () => {
    switchTab("verify");
    handleVerifySingleBallot();
  };

  $("btn-register-voter").onclick = async () => {
    try {
      await apiJson("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({
          login: $("reg-login").value,
          full_name: $("reg-name").value,
          passcode: $("reg-pass").value,
        }),
      });
      $("auth-login").value = $("reg-login").value;
      $("auth-passcode").value = $("reg-pass").value;
      $("reg-login").value = "";
      $("reg-name").value = "";
      $("reg-pass").value = "";
      await refreshAll();
    } catch (err) {
      alert(err.message);
    }
  };

  $("btn-pin-snapshot").onclick = () => {
    if (!state.ledger?.latest_snapshot) return;
    const snap = {
      ...state.ledger.latest_snapshot,
      election_id: state.election.election_id,
    };
    savePinnedSnapshot(snap);
    alert(`Снимок наблюдателя #${snap.id} (${snap.ballot_count} зап., root ${shortHex(snap.merkle_root, 10, 8)}) сохранён локально в браузере!`);
  };

  $("btn-refresh-bank").onclick = refreshAll;
  $("btn-verify-ballot").onclick = handleVerifySingleBallot;
  $("btn-audit-live").onclick = () => runClientAudit(null, "full-audit-result");

  $("audit-file-input").onchange = async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      await runClientAudit(parsed, "full-audit-result");
    } catch (err) {
      $("full-audit-result").innerHTML = `<div class="check-item fail">Ошибка чтения JSON: ${escapeHtml(err.message)}</div>`;
    }
  };

  $("btn-export-ledger").onclick = () => {
    if (!state.ledger) return;
    const blob = new Blob([JSON.stringify(state.ledger, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `deg-urn-snapshot-${state.ledger.ballots.length}.json`;
    a.click();
  };

  $("btn-close-tally").onclick = async () => {
    const indices = Array.from(document.querySelectorAll(".trustee-cb:checked")).map((cb) => Number(cb.value));
    try {
      await apiJson("/api/urn/close-tally", {
        method: "POST",
        body: JSON.stringify({ trustee_indices: indices }),
      });
      await refreshAll();
    } catch (err) {
      alert(err.message);
    }
  };

  document.querySelectorAll("[data-tamper]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        const res = await apiJson("/api/demo/tamper", {
          method: "POST",
          body: JSON.stringify({ mode: btn.dataset.tamper }),
        });
        await refreshAll();
        const report = await runClientAudit(null, "attack-output");
        const banner = document.createElement("div");
        banner.className = "callout warn";
        banner.innerHTML = `<strong>Сценарий:</strong> ${escapeHtml(res.message)}`;
        $("attack-output").prepend(banner);
        if (report.valid) {
          $("attack-output").innerHTML += `<div class="muted">Подсказка: если снимок наблюдателя не закреплён, добавьте его или перепроверьте.</div>`;
        }
      } catch (err) {
        alert(err.message);
      }
    };
  });

  $("btn-split-view").onclick = async () => {
    try {
      const sv = await apiJson("/api/demo/split-view", { method: "POST" });
      const sameCount = sv.view_a.ballot_count === sv.view_b.ballot_count;
      const diffRoot = sv.view_a.merkle_root !== sv.view_b.merkle_root;
      $("attack-output").innerHTML = `
        <div class="check-item fail">
          <strong>✗ ОБНАРУЖЕНА АТАКА SPLIT-VIEW (EQUIVOCATION):</strong>
          <div>Сервер выдал разным устройствам <strong>две разные валидно подписанные версии урны</strong> при одном и том же числе голосов (${sv.view_a.ballot_count})!</div>
        </div>
        <div class="grid-2" style="margin-top:8px;">
          <div class="card" style="margin:0;">
            <h3>Устройство А (Наблюдатель 1)</h3>
            <div class="mono">Записей: ${sv.view_a.ballot_count}<br/>Merkle Root: ${sv.view_a.merkle_root}<br/>Подпись Schnorr: валидна (${sv.both_signatures_valid})</div>
          </div>
          <div class="card" style="margin:0;">
            <h3>Устройство Б (Наблюдатель 2)</h3>
            <div class="mono">Записей: ${sv.view_b.ballot_count}<br/>Merkle Root: ${sv.view_b.merkle_root}<br/>Подпись Schnorr: валидна (${sv.both_signatures_valid})</div>
          </div>
        </div>
        <div class="callout" style="margin-top:8px;">
          <strong>Юридическое доказательство:</strong> ${sameCount && diffRoot ? "Две несовместимые корневые суммы, подписанные ключом урны — прямое математическое доказательство фальсификации на уровне сервера." : ""}
        </div>
      `;
    } catch (err) {
      alert(err.message);
    }
  };

  async function doRestore() {
    await apiJson("/api/demo/restore", { method: "POST" });
    await refreshAll();
    $("attack-output").innerHTML = `<div class="check-item ok"><strong>✓ Урна восстановлена к исходному целостному состоянию.</strong></div>`;
  }
  $("btn-restore-attacks").onclick = doRestore;
  $("btn-restore-banner").onclick = doRestore;

  $("btn-reset-demo").onclick = async () => {
    if (!confirm("Пересоздать демо-выборы с новыми криптоключами и сбросить локальный снимок наблюдателя?")) return;
    await apiJson("/api/demo/reset", { method: "POST" });
    localStorage.removeItem(OBSERVER_STORAGE_KEY);
    sessionStorage.removeItem(ADMIN_TOKEN_KEY);
    state.adminToken = "";
    state.selectedSeq = null;
    await refreshAll();
  };

  $("btn-admin-login").onclick = async () => {
    $("admin-login-error").textContent = "";
    try {
      const res = await apiJson("/api/admin/login", {
        method: "POST",
        body: JSON.stringify({
          login: $("admin-login-input").value,
          password: $("admin-password-input").value,
        }),
      });
      state.adminToken = res.token;
      sessionStorage.setItem(ADMIN_TOKEN_KEY, res.token);
      await loadAdminDashboard();
    } catch (err) {
      $("admin-login-error").textContent = err.message;
    }
  };

  $("btn-admin-refresh").onclick = loadAdminDashboard;
  $("btn-admin-logout").onclick = () => {
    state.adminToken = "";
    sessionStorage.removeItem(ADMIN_TOKEN_KEY);
    renderAdminAuthState();
  };

  await refreshAll();
});
