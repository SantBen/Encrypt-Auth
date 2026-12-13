const CAT_LABELS = {
  message: '메시지',
  memo: '메모',
  credential: '계정·키',
  document: '문서',
};

const state = {
  me: null,
  messages: [],
  categoryFilter: 'all',
  search: '',
  claimOpen: true,
  verifyResults: new Map(),
  expandedIds: new Set(),
  justLandedId: null,
};

const els = {
  userIdentity: document.getElementById('userIdentity'),
  peerLink: document.getElementById('peerLink'),
  vaultStatus: document.getElementById('vaultStatus'),
  vaultFingerprint: document.getElementById('vaultFingerprint'),
  refreshVaultBtn: document.getElementById('refreshVaultBtn'),
  categoryFilters: document.getElementById('categoryFilters'),
  searchInput: document.getElementById('searchInput'),
  statReceived: document.getElementById('statReceived'),
  statVerified: document.getElementById('statVerified'),
  oidcIdp: document.getElementById('oidcIdp'),
  oidcSub: document.getElementById('oidcSub'),
  oidcClaimsPre: document.getElementById('oidcClaimsPre'),
  visibleCount: document.getElementById('visibleCount'),
  toggleClaimBtn: document.getElementById('toggleClaimBtn'),
  inlineClaimWrap: document.getElementById('inlineClaimWrap'),
  claimForm: document.getElementById('claimForm'),
  shareKeyInput: document.getElementById('shareKeyInput'),
  inboxList: document.getElementById('inboxList'),
  toast: document.getElementById('toast'),
};

let toastTimer = null;
function showToast(msg) {
  els.toast.textContent = msg;
  els.toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => els.toast.classList.remove('show'), 2400);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function formatTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return `${d.getMonth() + 1}/${d.getDate()} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

async function api(url, options = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  if (res.status === 401) {
    window.location.href = '/login';
    throw new Error('Unauthorized');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

// Folder Tabs
document.querySelectorAll('.folder-tab').forEach((tab) => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.folder-tab').forEach((t) => {
      t.classList.remove('active');
      t.setAttribute('aria-selected', 'false');
    });
    document.querySelectorAll('.tab-pane').forEach((p) => p.classList.remove('active'));
    tab.classList.add('active');
    tab.setAttribute('aria-selected', 'true');
    document.getElementById(`pane-${tab.dataset.tab}`).classList.add('active');
  });
});

// Toggle Claim Bar (+ rotates 45deg -> X)
function setClaimOpen(open) {
  state.claimOpen = open;
  els.toggleClaimBtn.classList.toggle('open', open);
  els.inlineClaimWrap.classList.toggle('open', open);
  els.inlineClaimWrap.setAttribute('aria-hidden', String(!open));
  if (open) {
    setTimeout(() => els.shareKeyInput.focus(), 60);
  }
}

els.toggleClaimBtn.addEventListener('click', () => setClaimOpen(!state.claimOpen));

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && state.claimOpen) {
    setClaimOpen(false);
  } else if (
    e.key.toLowerCase() === 'n' &&
    !['INPUT', 'TEXTAREA'].includes(document.activeElement?.tagName)
  ) {
    e.preventDefault();
    setClaimOpen(true);
  }
});

// Claim One-Time Share Key Submit
els.claimForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const key = els.shareKeyInput.value.trim();
  if (!key) return;
  try {
    const received = await api('/api/claim', {
      method: 'POST',
      body: JSON.stringify({ shareKey: key }),
    });
    state.justLandedId = received.id;
    state.expandedIds.add(received.id);
    els.shareKeyInput.value = '';
    await loadInbox();
    showToast(`"${received.title}" 수령 완료 (공유 키 즉시 소진됨)`);
  } catch (err) {
    showToast(`열람 불가: ${err.message}`);
  }
});

// Filters
els.categoryFilters.addEventListener('click', (e) => {
  const chip = e.target.closest('.filter-chip');
  if (!chip) return;
  state.categoryFilter = chip.dataset.cat;
  els.categoryFilters.querySelectorAll('.filter-chip').forEach((c) =>
    c.classList.toggle('active', c === chip),
  );
  renderInbox();
});

els.searchInput.addEventListener('input', () => {
  state.search = els.searchInput.value.trim().toLowerCase();
  renderInbox();
});

els.refreshVaultBtn.addEventListener('click', async () => {
  await loadVaultStatus(true);
});

function renderInbox() {
  const filtered = state.messages.filter((m) => {
    if (state.categoryFilter !== 'all' && m.category !== state.categoryFilter) return false;
    if (state.search) {
      const hay = `${m.title} ${m.plaintext} ${m.sender?.username || ''} ${m.sender?.email || ''}`.toLowerCase();
      if (!hay.includes(state.search)) return false;
    }
    return true;
  });

  els.visibleCount.textContent = String(filtered.length);
  els.statReceived.textContent = String(state.messages.length);
  let verifiedCount = 0;
  for (const res of state.verifyResults.values()) {
    if (res.valid) verifiedCount += 1;
  }
  els.statVerified.textContent = String(verifiedCount);

  if (filtered.length === 0) {
    els.inboxList.innerHTML = `<div class="empty-state">수령한 메시지가 없습니다. 상단에 일회성 공유 키(SV-…)를 입력해 데이터를 열어보세요.</div>`;
    return;
  }

  els.inboxList.innerHTML = '';
  for (const msg of filtered) {
    const card = document.createElement('article');
    const vResult = state.verifyResults.get(msg.id);
    const isExpanded = state.expandedIds.has(msg.id) || Boolean(vResult);

    card.className = 'release-card';
    if (isExpanded) card.classList.add('expanded');
    if (state.justLandedId === msg.id) {
      card.classList.add('landing');
      state.justLandedId = null;
    }

    const verifyBanner = vResult
      ? `<div class="verify-banner ${vResult.valid ? 'ok' : 'fail'}">
          ${
            vResult.valid
              ? `✓ Ed25519 발신자 서명 및 SHA-256 원문 무결성 유효 (key: ${escapeHtml(vResult.keyFingerprint)})`
              : `✕ 1-byte 변조 탐지 — Ed25519 서명 검증 실패 (key: ${escapeHtml(vResult.keyFingerprint)})`
          }
        </div>`
      : '';

    const senderLabel = msg.sender?.username || msg.sender?.email || 'unknown';

    card.innerHTML = `
      <div class="card-head">
        <div class="card-title-group">
          <span class="env-dot ${escapeHtml(msg.category)}"></span>
          <span class="card-name">${escapeHtml(msg.title)}</span>
          <span class="card-sub-inline">from ${escapeHtml(senderLabel)}</span>
        </div>
        <span class="card-sub-inline">${formatTime(msg.claimedAt)}</span>
      </div>
      <div class="card-details">
        <div class="inbox-plaintext-box">
          <div class="plaintext-content selectable">${escapeHtml(msg.plaintext)}</div>
          <button type="button" class="icon-btn" data-action="copy" title="내용 복사">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
          </button>
        </div>
        <div class="card-meta-row">
          <div class="meta-items">
            <span>${CAT_LABELS[msg.category] || msg.category}</span>
            <span>발신: ${escapeHtml(senderLabel)}</span>
            <span class="mono-val muted">key ${escapeHtml(msg.signedReceipt?.keyFingerprint || '—')}</span>
          </div>
          <div class="card-actions">
            <button type="button" class="mini-action-btn accent" data-action="verify" title="Ed25519 서명 검증">서명 검증</button>
            <button type="button" class="mini-action-btn warn" data-action="tamper" title="1-byte 변조 시뮬레이션">1-byte 변조</button>
            <button type="button" class="icon-btn danger" data-action="delete" title="수신함에서 삭제">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                <polyline points="3 6 5 6 21 6"/>
                <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>
              </svg>
            </button>
          </div>
        </div>
        ${verifyBanner}
      </div>
    `;

    // 0.6s Hover Progressive Disclosure
    let hoverTimer = null;
    card.addEventListener('mouseenter', () => {
      if (state.expandedIds.has(msg.id) || state.verifyResults.has(msg.id)) return;
      hoverTimer = setTimeout(() => card.classList.add('expanded'), 600);
    });
    card.addEventListener('mouseleave', () => {
      clearTimeout(hoverTimer);
      if (!state.expandedIds.has(msg.id) && !state.verifyResults.has(msg.id)) {
        card.classList.remove('expanded');
      }
    });

    card.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-action]');
      if (!btn) return;
      const action = btn.dataset.action;

      if (action === 'copy') {
        await navigator.clipboard?.writeText(msg.plaintext || '');
        showToast('메시지가 클립보드에 복사됨');
      } else if (action === 'verify' || action === 'tamper') {
        try {
          const res = await api(`/api/inbox/${msg.id}/verify`, {
            method: 'POST',
            body: JSON.stringify({ tamperTest: action === 'tamper' }),
          });
          state.verifyResults.set(msg.id, res);
          renderInbox();
          showToast(res.valid ? 'Ed25519 서명 검증 성공' : '1-byte 변조 탐지됨 (서명 무효)');
        } catch (err) {
          showToast(`검증 실패: ${err.message}`);
        }
      } else if (action === 'delete') {
        try {
          await api(`/api/inbox/${msg.id}`, { method: 'DELETE' });
          state.expandedIds.delete(msg.id);
          state.verifyResults.delete(msg.id);
          await loadInbox();
          showToast('수신함에서 삭제됨');
        } catch (err) {
          showToast(`삭제 실패: ${err.message}`);
        }
      }
    });

    els.inboxList.appendChild(card);
  }
}

async function loadVaultStatus(notify = false) {
  try {
    const data = await api('/api/vault-status');
    els.vaultStatus.textContent = '연결됨';
    els.vaultStatus.style.color = 'var(--accent)';
    els.vaultFingerprint.textContent = data.keyFingerprint || '—';
    if (notify) showToast(`SecretVault 연결 확인 (${data.keyFingerprint})`);
  } catch (err) {
    els.vaultStatus.textContent = '연결 불가 (502)';
    els.vaultStatus.style.color = '#dc2626';
    els.vaultFingerprint.textContent = '—';
    if (notify) showToast(`Vault 연결 오류: ${err.message}`);
  }
}

async function loadInbox() {
  const data = await api('/api/inbox');
  state.messages = data.messages || [];
  renderInbox();
}

async function init() {
  try {
    const me = await api('/api/me');
    state.me = me;
    const idpLabel = me.user.idp === 'google' ? 'Google' : 'Keycloak';
    els.userIdentity.textContent = `${me.user.email || me.user.preferred_username} · ${idpLabel}`;
    els.peerLink.href = me.peerServiceUrl || 'http://localhost:3001';
    els.oidcIdp.textContent = idpLabel;
    els.oidcSub.textContent = me.user.sub;
    els.oidcClaimsPre.textContent = JSON.stringify(me.claims || me.user, null, 2);
    await Promise.all([loadVaultStatus(false), loadInbox()]);
  } catch (err) {
    showToast(`초기화 오류: ${err.message}`);
  }
}

init();
