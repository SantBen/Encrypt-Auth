const userChip = document.getElementById('userChip');
const peerLink = document.getElementById('peerLink');
const keyInfo = document.getElementById('keyInfo');
const docList = document.getElementById('docList');
const docForm = document.getElementById('docForm');
const docTitle = document.getElementById('docTitle');
const docPlaintext = document.getElementById('docPlaintext');
const formStatus = document.getElementById('formStatus');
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

function showStatus(msg, type = 'success') {
  formStatus.textContent = msg;
  formStatus.className = `status-banner ${type}`;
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
    throw new Error(data.error || `요청 실패 (${resp.status})`);
  }
  return data;
}

function renderKeyBundle(bundle) {
  keyInfo.innerHTML = `
    <div class="key-box">
      <h4>활성 Key ID: <code class="mono">${escapeHtml(bundle.keyId)}</code></h4>
      <div class="key-meta">발급 시각: ${escapeHtml(new Date(bundle.createdAt).toLocaleString('ko-KR'))}</div>
    </div>
    <div class="key-box">
      <h4>${escapeHtml(bundle.kem.algorithm)} — ${escapeHtml(bundle.kem.standard)}</h4>
      <div class="key-meta">공개키(ek): <strong>${bundle.kem.publicKeyBytes} bytes</strong> · 비밀키(dk): <strong>${bundle.kem.secretKeyBytes} bytes</strong></div>
      <code class="mono">${escapeHtml(bundle.kem.publicKeyPreview)}</code>
    </div>
    <div class="key-box">
      <h4>${escapeHtml(bundle.dsa.algorithm)} — ${escapeHtml(bundle.dsa.standard)}</h4>
      <div class="key-meta">공개키(pk): <strong>${bundle.dsa.publicKeyBytes} bytes</strong> · 비밀키(sk): <strong>${bundle.dsa.secretKeyBytes} bytes</strong></div>
      <code class="mono">${escapeHtml(bundle.dsa.publicKeyPreview)}</code>
    </div>
  `;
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

function renderDocuments(docs) {
  if (!docs.length) {
    docList.innerHTML = '<p class="hint">아직 암호화된 문서가 없습니다. 위 폼에서 첫 PQC 기밀 문서를 작성해 보세요.</p>';
    return;
  }

  docList.innerHTML = docs
    .map(
      (doc) => `
      <article class="doc-item">
        <h3>${escapeHtml(doc.title)}</h3>
        <div class="doc-badges">
          <span class="pill">${escapeHtml(doc.algorithm)}</span>
          <span class="pill ${doc.isOwner ? 'owner' : ''}">${doc.isOwner ? '내 문서' : escapeHtml(doc.authorName)}</span>
          <span class="pill no-plain">평문 미저장</span>
        </div>
        <div class="doc-stats">
          <div>작성자: <strong>${escapeHtml(doc.authorName)}</strong> (<code class="mono">${escapeHtml(doc.authorSub.slice(0, 12))}...</code>)</div>
          <div>Key ID: <code class="mono">${escapeHtml(doc.keyId)}</code> · 작성: ${escapeHtml(new Date(doc.createdAt).toLocaleString('ko-KR'))}</div>
          <div>KEM 암호문: <strong>${doc.kemCipherTextBytes} B</strong> · AES-GCM 암호문: <strong>${doc.encryptedContentBytes} B</strong> · ML-DSA 서명: <strong>${doc.signatureBytes} B</strong></div>
          <div>SHA-256 다이제스트: <code class="mono">${escapeHtml(doc.digestHex.slice(0, 32))}...</code></div>
          <div>암호문 미리보기: <code class="mono">${escapeHtml(doc.encryptedContentPreview)}</code></div>
        </div>
      </article>`,
    )
    .join('');
}

async function loadMe() {
  const data = await apiJson('/api/me');
  userChip.textContent = `${data.user.name} (${data.user.username}) · ${data.user.email || 'INU'}`;
  if (data.service?.peerUrl) {
    peerLink.href = data.service.peerUrl;
  }
  renderKeyBundle(data.keyBundle);
  renderTokens(data.tokens, data.service);
}

async function loadDocuments() {
  const data = await apiJson('/api/documents');
  renderDocuments(data.documents);
}

document.getElementById('fillSampleBtn').addEventListener('click', () => {
  const now = new Date().toLocaleTimeString('ko-KR');
  docTitle.value = `인천대 PQC 기밀 연구 노트 (${now})`;
  docPlaintext.value =
    '이 문서는 NIST FIPS 203(ML-KEM-768, Module-LWE)으로 공유 비밀키를 캡슐화하고 AES-256-GCM으로 암호화한 뒤, FIPS 204(ML-DSA-65, Module-SIS)로 전자서명되었습니다.';
});

document.getElementById('rotateKeyBtn').addEventListener('click', async () => {
  try {
    const data = await apiJson('/api/keys/rotate', { method: 'POST' });
    renderKeyBundle(data.keyBundle);
    showStatus(data.message, 'success');
  } catch (err) {
    showStatus(err.message, 'error');
  }
});

document.getElementById('refreshDocsBtn').addEventListener('click', async () => {
  try {
    await loadDocuments();
  } catch (err) {
    showStatus(err.message, 'error');
  }
});

docForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const data = await apiJson('/api/documents', {
      method: 'POST',
      body: JSON.stringify({
        title: docTitle.value,
        plaintext: docPlaintext.value,
      }),
    });
    docTitle.value = '';
    docPlaintext.value = '';
    showStatus(data.message, 'success');
    await loadDocuments();
  } catch (err) {
    showStatus(err.message, 'error');
  }
});

(async () => {
  try {
    await Promise.all([loadMe(), loadDocuments()]);
  } catch (err) {
    showStatus(err.message, 'error');
  }
})();
