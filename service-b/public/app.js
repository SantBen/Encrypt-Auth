const userChip = document.getElementById('userChip');
const peerLink = document.getElementById('peerLink');
const docList = document.getElementById('docList');
const benchmarkContainer = document.getElementById('benchmarkContainer');
const claimsSummary = document.getElementById('claimsSummary');
const idTokenPre = document.getElementById('idTokenPre');
const accessTokenPre = document.getElementById('accessTokenPre');
const clientBadge = document.getElementById('clientBadge');

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function apiJson(url, options = {}) {
  const resp = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  if (resp.status === 401) {
    window.location.href = '/login';
    throw new Error('세션이 만료되어 로그인 페이지로 이동합니다.');
  }
  const data = await resp.json();
  if (!resp.ok) {
    const err = new Error(data.error || `요청 실패 (${resp.status})`);
    err.status = resp.status;
    throw err;
  }
  return data;
}

function renderTokens(tokens, service) {
  clientBadge.textContent = `client_id: ${service.clientId}`;
  const idPayload = tokens.idToken?.payload || {};
  const accessPayload = tokens.accessToken?.payload || {};
  const expText = idPayload.exp
    ? new Date(idPayload.exp * 1000).toLocaleString('ko-KR')
    : '-';

  const summaryItems = [
    ['iss (발급자)', idPayload.iss || accessPayload.iss || '-'],
    ['sub (사용자 식별자)', idPayload.sub || '-'],
    ['azp (인가 클라이언트)', accessPayload.azp || idPayload.aud || '-'],
    ['sid (중앙 SSO 세션)', idPayload.sid || accessPayload.sid || '-'],
    ['exp (만료 시각)', expText],
  ];

  claimsSummary.innerHTML = summaryItems
    .map(
      ([label, val]) => `
      <div class="claim-card">
        <div class="label">${escapeHtml(label)}</div>
        <div class="val">${escapeHtml(val)}</div>
      </div>`,
    )
    .join('');

  idTokenPre.textContent = JSON.stringify(
    tokens.idToken ? { header: tokens.idToken.header, payload: tokens.idToken.payload } : null,
    null,
    2,
  );
  accessTokenPre.textContent = JSON.stringify(
    tokens.accessToken
      ? { header: tokens.accessToken.header, payload: tokens.accessToken.payload }
      : null,
    null,
    2,
  );
}

function setDocResult(docId, html, styleClass) {
  const box = document.getElementById(`result-${docId}`);
  if (!box) return;
  box.className = `result-box ${styleClass}`;
  box.innerHTML = html;
}

async function handleVerify(docId, tamperMode) {
  try {
    const res = await apiJson('/api/verify', {
      method: 'POST',
      body: JSON.stringify({ documentId: docId, tamperMode }),
    });
    if (res.valid) {
      setDocResult(
        docId,
        `<div class="result-title">VALID — ML-DSA-65 서명 검증 성공 (무결성 확인)</div>
         <div>서명 크기: <strong>${res.signatureBytes} B</strong> · 공개키: <strong>${res.publicKeyBytes} B</strong></div>
         <div>SHA-256 Digest: <code class="mono">${escapeHtml(res.digestHex)}</code></div>`,
        'valid',
      );
    } else {
      setDocResult(
        docId,
        `<div class="result-title">INVALID — 위변조 탐지됨! (${escapeHtml(
          tamperMode === 'title' ? '제목 1글자 변조' : '암호문 1바이트 변조',
        )})</div>
         <div>원본 Digest: <code class="mono">${escapeHtml(res.originalDigestHex.slice(0, 32))}...</code></div>
         <div>변조 Digest: <code class="mono">${escapeHtml(res.digestHex.slice(0, 32))}...</code></div>
         <div>변조된 제목: <code class="mono">${escapeHtml(res.testedTitle)}</code></div>`,
        'invalid',
      );
    }
  } catch (err) {
    setDocResult(docId, `<div class="result-title">검증 오류</div><div>${escapeHtml(err.message)}</div>`, 'invalid');
  }
}

async function handleDecrypt(docId) {
  try {
    const res = await apiJson('/api/decrypt', {
      method: 'POST',
      body: JSON.stringify({ documentId: docId }),
    });
    setDocResult(
      docId,
      `<div class="result-title">ML-KEM-768 역캡슐화 + AES-256-GCM 복호화 성공 (Key ID: ${escapeHtml(res.keyId)})</div>
       <div class="plain-pre">${escapeHtml(res.plaintext)}</div>`,
      'plain',
    );
  } catch (err) {
    setDocResult(
      docId,
      `<div class="result-title">${err.status === 403 ? '403 Forbidden — 복호화 권한 없음' : '복호화 오류'}</div>
       <div>${escapeHtml(err.message)}</div>`,
      'invalid',
    );
  }
}

function renderDocuments(docs) {
  if (!docs.length) {
    docList.innerHTML =
      '<div class="empty-box">아직 Service A에서 발급한 암호화 문서가 없습니다. Service A에서 문서를 먼저 작성해 주세요.</div>';
    return;
  }

  docList.innerHTML = docs
    .map(
      (doc) => `
      <article class="doc-item">
        <h3>${escapeHtml(doc.title)}</h3>
        <div class="doc-badges">
          <span class="pill">${escapeHtml(doc.algorithm)}</span>
          <span class="pill ${doc.isOwner ? 'owner' : 'foreign'}">${
            doc.isOwner ? '내 문서 (복호화 가능)' : `타인 문서 (${escapeHtml(doc.authorName)}) · 복호화 403`
          }</span>
        </div>
        <div class="doc-meta">
          <div>작성자: <strong>${escapeHtml(doc.authorName)}</strong> · Key ID: <code class="mono">${escapeHtml(doc.keyId)}</code></div>
          <div>작성 시각: ${escapeHtml(new Date(doc.createdAt).toLocaleString('ko-KR'))}</div>
          <div>KEM 암호문: <strong>${doc.kemCipherTextBytes} B</strong> · 본문 암호문: <strong>${doc.encryptedContentBytes} B</strong> · ML-DSA 서명: <strong>${doc.signatureBytes} B</strong></div>
        </div>
        <div class="doc-actions">
          <button class="btn btn-primary" type="button" data-action="verify" data-id="${escapeHtml(doc.id)}">ML-DSA-65 서명 검증</button>
          <button class="btn btn-warn" type="button" data-action="tamper-title" data-id="${escapeHtml(doc.id)}">1글자 위변조 (제목)</button>
          <button class="btn btn-danger" type="button" data-action="tamper-ct" data-id="${escapeHtml(doc.id)}">1바이트 위변조 (암호문)</button>
          <button class="btn btn-dark" type="button" data-action="decrypt" data-id="${escapeHtml(doc.id)}">ML-KEM-768 복호화</button>
        </div>
        <div id="result-${escapeHtml(doc.id)}"></div>
      </article>`,
    )
    .join('');

  docList.querySelectorAll('button[data-action]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.id;
      const action = btn.dataset.action;
      if (action === 'verify') handleVerify(id, 'none');
      else if (action === 'tamper-title') handleVerify(id, 'title');
      else if (action === 'tamper-ct') handleVerify(id, 'ciphertext');
      else if (action === 'decrypt') handleDecrypt(id);
    });
  });
}

function renderBarChart(title, items, valueKey, unit) {
  const maxVal = Math.max(...items.map((x) => x[valueKey]), 1);
  return `
    <div class="chart-card">
      <h3>${escapeHtml(title)}</h3>
      ${items
        .map((item) => {
          const pct = Math.max(4, Math.round((item[valueKey] / maxVal) * 100));
          return `
            <div class="bar-row">
              <div class="bar-label">
                <span>${escapeHtml(item.name)}</span>
                <span>${escapeHtml(item[valueKey])} ${escapeHtml(unit)}</span>
              </div>
              <div class="bar-track">
                <div class="bar-fill ${item.quantumSafe ? 'pqc' : 'classic'}" style="width: ${pct}%"></div>
              </div>
            </div>`;
        })
        .join('')}
    </div>
  `;
}

function renderBenchmark(report) {
  const rows = report.results
    .map(
      (r) => `
      <tr>
        <td><strong>${escapeHtml(r.name)}</strong><br/><small>${escapeHtml(r.family)}</small></td>
        <td>${escapeHtml(r.category)}</td>
        <td><span class="${r.quantumSafe ? 'q-safe' : 'q-vuln'}">${r.quantumSafe ? '양자내성' : '양자취약(Shor)'}</span></td>
        <td>${r.keygenMs} ms</td>
        <td>${escapeHtml(r.op1Label)}: <strong>${r.op1Ms} ms</strong></td>
        <td>${escapeHtml(r.op2Label)}: <strong>${r.op2Ms} ms</strong></td>
        <td>${r.publicKeyBytes} B</td>
        <td>${escapeHtml(r.outputLabel)}: <strong>${r.outputBytes} B</strong></td>
      </tr>`,
    )
    .join('');

  benchmarkContainer.innerHTML = `
    <table class="bench-table">
      <thead>
        <tr>
          <th>알고리즘</th>
          <th>구분</th>
          <th>양자 내성</th>
          <th>키 생성</th>
          <th>암호화 / 서명</th>
          <th>복호화 / 검증</th>
          <th>공개키 크기</th>
          <th>암호문 / 서명 크기</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
    <div class="chart-grid">
      ${renderBarChart('공개키 크기 비교 (bytes)', report.results, 'publicKeyBytes', 'B')}
      ${renderBarChart('암호문 / 전자서명 크기 비교 (bytes)', report.results, 'outputBytes', 'B')}
      ${renderBarChart('키 생성 소요 시간 비교 (ms)', report.results, 'keygenMs', 'ms')}
      ${renderBarChart('서명 / 캡슐화 소요 시간 비교 (ms)', report.results, 'op1Ms', 'ms')}
    </div>
  `;
}

async function loadMe() {
  const data = await apiJson('/api/me');
  userChip.textContent = `${data.user.name} (${data.user.username}) · ${data.user.email || 'INU'}`;
  if (data.service?.peerUrl) {
    peerLink.href = data.service.peerUrl;
  }
  renderTokens(data.tokens, data.service);
}

async function loadDocuments() {
  const data = await apiJson('/api/documents');
  renderDocuments(data.documents);
}

document.getElementById('refreshDocsBtn').addEventListener('click', loadDocuments);

document.getElementById('runBenchmarkBtn').addEventListener('click', async () => {
  benchmarkContainer.innerHTML = '<div class="empty-box">RSA-2048, ECDSA P-256, ML-KEM-768, ML-DSA-65 벤치마크 측정 중...</div>';
  try {
    const report = await apiJson('/api/benchmark', { method: 'POST' });
    renderBenchmark(report);
  } catch (err) {
    benchmarkContainer.innerHTML = `<div class="result-box invalid">${escapeHtml(err.message)}</div>`;
  }
});

(async () => {
  try {
    await Promise.all([loadMe(), loadDocuments()]);
  } catch (err) {
    docList.innerHTML = `<div class="result-box invalid">${escapeHtml(err.message)}</div>`;
  }
})();
