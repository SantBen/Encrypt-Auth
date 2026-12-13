const CAT_LABELS = {
  message: '메시지',
  memo: '메모',
  credential: '계정·키',
  document: '문서',
};

const SHARE_STATUS_LABELS = {
  pending: '대기중',
  claimed: '수령완료',
  revoked: '폐기됨',
  expired: '만료됨',
};

const state = {
  me: null,
  kekVersion: 1,
  items: [],
  shares: [],
  categoryFilter: 'all',
  search: '',
  createOpen: false,
  createCategory: 'message',
  createExpiresAt: null,
  editingId: null,
  decryptedMap: new Map(),
  issuedKeyMap: new Map(), // itemId -> { shareKey, shareId }
  justLandedId: null,
};

const els = {
  userIdentity: document.getElementById('userIdentity'),
  peerLink: document.getElementById('peerLink'),
  kekVersionBadge: document.getElementById('kekVersionBadge'),
  keyFingerprintBadge: document.getElementById('keyFingerprintBadge'),
  rotateKekBtn: document.getElementById('rotateKekBtn'),
  categoryFilters: document.getElementById('categoryFilters'),
  searchInput: document.getElementById('searchInput'),
  statTotal: document.getElementById('statTotal'),
  statClaimed: document.getElementById('statClaimed'),
  refreshSharesBtn: document.getElementById('refreshSharesBtn'),
  sharesAuditList: document.getElementById('sharesAuditList'),
  oidcIdp: document.getElementById('oidcIdp'),
  oidcSub: document.getElementById('oidcSub'),
  oidcClaimsPre: document.getElementById('oidcClaimsPre'),
  visibleCount: document.getElementById('visibleCount'),
  toggleCreateBtn: document.getElementById('toggleCreateBtn'),
  inlineCreateWrap: document.getElementById('inlineCreateWrap'),
  createForm: document.getElementById('createForm'),
  newTitle: document.getElementById('newTitle'),
  newContent: document.getElementById('newContent'),
  newNote: document.getElementById('newNote'),
  createCatGroup: document.getElementById('createCatGroup'),
  createExpiryBtn: document.getElementById('createExpiryBtn'),
  createExpiryLabel: document.getElementById('createExpiryLabel'),
  createExpiryPopover: document.getElementById('createExpiryPopover'),
  cancelCreateBtn: document.getElementById('cancelCreateBtn'),
  itemsList: document.getElementById('itemsList'),
  toast: document.getElementById('toast'),
};

let toastTimer = null;
function showToast(msg) {
  els.toast.textContent = msg;
  els.toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => els.toast.classList.remove('show'), 2200);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function formatShortDate(iso) {
  if (!iso) return '만료 없음';
  const d = new Date(iso);
  return `${d.getMonth() + 1}월 ${d.getDate()}일`;
}

function formatDateTime(iso) {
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
    if (tab.dataset.tab === 'shares') {
      loadVault().catch(() => {});
    }
  });
});

// Create Form Toggle (+ rotates 45deg -> X)
function setCreateOpen(open) {
  state.createOpen = open;
  els.toggleCreateBtn.classList.toggle('open', open);
  els.inlineCreateWrap.classList.toggle('open', open);
  els.inlineCreateWrap.setAttribute('aria-hidden', String(!open));
  if (open) {
    setTimeout(() => els.newTitle.focus(), 60);
  } else {
    els.createExpiryPopover.classList.remove('open');
  }
}

els.toggleCreateBtn.addEventListener('click', () => setCreateOpen(!state.createOpen));
els.cancelCreateBtn.addEventListener('click', () => setCreateOpen(false));

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    if (state.editingId) {
      state.editingId = null;
      renderItems();
      return;
    }
    if (state.createOpen) setCreateOpen(false);
    els.createExpiryPopover.classList.remove('open');
  } else if (
    e.key.toLowerCase() === 'n' &&
    !['INPUT', 'TEXTAREA'].includes(document.activeElement?.tagName)
  ) {
    e.preventDefault();
    setCreateOpen(true);
  }
});

// Category pills in create form
els.createCatGroup.addEventListener('click', (e) => {
  const btn = e.target.closest('.env-pill');
  if (!btn) return;
  state.createCategory = btn.dataset.cat;
  els.createCatGroup.querySelectorAll('.env-pill').forEach((b) =>
    b.classList.toggle('active', b === btn),
  );
});

// Custom Expiry Popover
els.createExpiryBtn.addEventListener('click', (e) => {
  e.stopPropagation();
  els.createExpiryPopover.classList.toggle('open');
});

els.createExpiryPopover.addEventListener('click', (e) => {
  const btn = e.target.closest('button');
  if (!btn) return;
  const val = btn.dataset.days;
  if (val === 'none') {
    state.createExpiresAt = null;
    els.createExpiryLabel.textContent = '만료 없음';
    els.createExpiryBtn.classList.add('dashed');
  } else {
    const days = Number(val);
    const dt = new Date(Date.now() + days * 86400_000);
    state.createExpiresAt = dt.toISOString();
    els.createExpiryLabel.textContent = days < 0 ? '어제 (만료)' : formatShortDate(state.createExpiresAt);
    els.createExpiryBtn.classList.remove('dashed');
  }
  els.createExpiryPopover.classList.remove('open');
});

document.addEventListener('click', (e) => {
  if (!e.target.closest('.popover-anchor')) {
    els.createExpiryPopover.classList.remove('open');
  }
});

// Create Item Submit
els.createForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const created = await api('/api/items', {
      method: 'POST',
      body: JSON.stringify({
        title: els.newTitle.value.trim(),
        content: els.newContent.value,
        category: state.createCategory,
        note: els.newNote.value.trim(),
        expiresAt: state.createExpiresAt,
      }),
    });
    state.justLandedId = created.id;
    els.newTitle.value = '';
    els.newContent.value = '';
    els.newNote.value = '';
    state.createExpiresAt = null;
    els.createExpiryLabel.textContent = '만료 없음';
    els.createExpiryBtn.classList.add('dashed');
    setCreateOpen(false);
    await loadVault();
    showToast(`"${created.title}" 암호화 저장됨`);
  } catch (err) {
    showToast(`오류: ${err.message}`);
  }
});

// Sidebar Filters
els.categoryFilters.addEventListener('click', (e) => {
  const chip = e.target.closest('.filter-chip');
  if (!chip) return;
  state.categoryFilter = chip.dataset.cat;
  els.categoryFilters.querySelectorAll('.filter-chip').forEach((c) =>
    c.classList.toggle('active', c === chip),
  );
  renderItems();
});

els.searchInput.addEventListener('input', () => {
  state.search = els.searchInput.value.trim().toLowerCase();
  renderItems();
});

els.refreshSharesBtn.addEventListener('click', async () => {
  await loadVault();
  showToast('전달 이력 갱신됨');
});

// Rotate KEK
els.rotateKekBtn.addEventListener('click', async () => {
  try {
    const res = await api('/api/keys/rotate', { method: 'POST' });
    state.kekVersion = res.kekVersion;
    els.kekVersionBadge.textContent = `v${res.kekVersion}`;
    await loadVault();
    showToast(`KEK v${res.kekVersion} 로테이션 완료 (${res.rotatedCount}건 재래핑)`);
  } catch (err) {
    showToast(`로테이션 실패: ${err.message}`);
  }
});

function renderSharesAudit() {
  if (state.shares.length === 0) {
    els.sharesAuditList.innerHTML = `<div class="audit-empty">발급된 일회성 공유 키가 없습니다.</div>`;
    return;
  }

  els.sharesAuditList.innerHTML = state.shares
    .map((sh) => {
      const statusLabel = SHARE_STATUS_LABELS[sh.status] || sh.status;
      const recipientLine =
        sh.status === 'claimed' && sh.claimedBy
          ? `<div class="audit-recipient">수령자: <strong>${escapeHtml(sh.claimedBy.username)}</strong>${sh.claimedBy.email ? ` (${escapeHtml(sh.claimedBy.email)})` : ''} · ${formatDateTime(sh.claimedAt)}</div>`
          : `<div class="audit-recipient muted">발급: ${formatDateTime(sh.createdAt)}</div>`;
      const revokeBtn =
        sh.status === 'pending'
          ? `<button type="button" class="mini-revoke-btn" data-revoke-id="${escapeHtml(sh.id)}">폐기</button>`
          : '';

      return `
        <div class="audit-row status-${escapeHtml(sh.status)}">
          <div class="audit-top">
            <span class="audit-title">${escapeHtml(sh.itemTitle)}</span>
            <span class="share-pill ${escapeHtml(sh.status)}">${statusLabel}</span>
          </div>
          <div class="audit-mid">
            <span class="mono-val muted">${escapeHtml(sh.keyHint)}</span>
            ${revokeBtn}
          </div>
          ${recipientLine}
        </div>
      `;
    })
    .join('');
}

els.sharesAuditList.addEventListener('click', async (e) => {
  const btn = e.target.closest('[data-revoke-id]');
  if (!btn) return;
  try {
    await api(`/api/shares/${btn.dataset.revokeId}/revoke`, { method: 'POST' });
    await loadVault();
    showToast('미사용 공유 키가 폐기되었습니다');
  } catch (err) {
    showToast(`폐기 실패: ${err.message}`);
  }
});

function renderItems() {
  const filtered = state.items.filter((item) => {
    if (state.categoryFilter !== 'all' && item.category !== state.categoryFilter) return false;
    if (state.search) {
      const hay = `${item.title} ${item.note} ${item.category}`.toLowerCase();
      if (!hay.includes(state.search)) return false;
    }
    return true;
  });

  els.visibleCount.textContent = String(filtered.length);
  els.statTotal.textContent = String(state.items.length);
  els.statClaimed.textContent = String(state.shares.filter((sh) => sh.status === 'claimed').length);

  if (filtered.length === 0) {
    els.itemsList.innerHTML = `<div class="empty-state">저장된 데이터가 없습니다. 우측 상단 + 버튼 또는 N 키로 암호화 항목을 추가하세요.</div>`;
    return;
  }

  els.itemsList.innerHTML = '';
  for (const item of filtered) {
    const card = document.createElement('article');
    const isEditing = state.editingId === item.id;
    const decryptedVal = state.decryptedMap.get(item.id);
    const issuedKey = state.issuedKeyMap.get(item.id);
    const itemShares = item.shares || [];
    const latestClaimed = itemShares.find((sh) => sh.status === 'claimed');
    const pendingCount = itemShares.filter((sh) => sh.status === 'pending').length;

    card.className = 'secret-card';
    if (!item.expiresAt) card.classList.add('no-expiry');
    if (item.expired) card.classList.add('expired');
    if (isEditing || decryptedVal || issuedKey) card.classList.add('expanded');
    if (state.justLandedId === item.id) {
      card.classList.add('landing');
      state.justLandedId = null;
    }

    if (isEditing) {
      card.innerHTML = `
        <form class="inline-form" style="border:none;padding:0;background:transparent" data-edit-id="${escapeHtml(item.id)}">
          <div class="inline-row-1">
            <input name="title" class="inline-input" value="${escapeHtml(item.title)}" required />
            <input name="content" class="inline-input" type="text" placeholder="새 내용 (비워두면 기존 암호문 유지)" />
          </div>
          <div class="inline-row-2">
            <div class="inline-toolbar-left">
              <div class="env-pill-group">
                ${['message', 'memo', 'credential', 'document']
                  .map(
                    (c) =>
                      `<button type="button" class="env-pill ${item.category === c ? 'active' : ''}" data-edit-cat="${c}">${CAT_LABELS[c]}</button>`,
                  )
                  .join('')}
              </div>
              <input name="note" class="inline-mini-input" value="${escapeHtml(item.note)}" placeholder="설명 메모" />
            </div>
            <div class="inline-toolbar-right">
              <button type="submit" class="icon-btn accent" title="저장 (Enter)">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"/></svg>
              </button>
              <button type="button" class="icon-btn" data-cancel-edit title="취소 (Esc)">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
              </button>
            </div>
          </div>
        </form>
      `;
      let editCat = item.category;
      const form = card.querySelector('form');
      form.addEventListener('click', (e) => {
        const eb = e.target.closest('[data-edit-cat]');
        if (eb) {
          editCat = eb.dataset.editCat;
          form.querySelectorAll('[data-edit-cat]').forEach((b) =>
            b.classList.toggle('active', b === eb),
          );
        }
        if (e.target.closest('[data-cancel-edit]')) {
          state.editingId = null;
          renderItems();
        }
      });
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          const fd = new FormData(form);
          await api(`/api/items/${item.id}`, {
            method: 'PUT',
            body: JSON.stringify({
              title: fd.get('title'),
              note: fd.get('note'),
              category: editCat,
              content: fd.get('content') || undefined,
            }),
          });
          state.editingId = null;
          state.decryptedMap.delete(item.id);
          await loadVault();
          showToast('항목 업데이트됨');
        } catch (err) {
          showToast(`수정 실패: ${err.message}`);
        }
      });
      els.itemsList.appendChild(card);
      continue;
    }

    let headSummary = '';
    if (latestClaimed?.claimedBy) {
      headSummary = `<span class="share-pill claimed">수령됨 · ${escapeHtml(latestClaimed.claimedBy.username)}</span>`;
    } else if (pendingCount > 0) {
      headSummary = `<span class="share-pill pending">키 대기 ${pendingCount}</span>`;
    }

    const shareHistoryHtml =
      itemShares.length > 0
        ? `<div class="card-share-history">
            ${itemShares
              .slice(0, 3)
              .map((sh) => {
                const st = SHARE_STATUS_LABELS[sh.status] || sh.status;
                const who =
                  sh.status === 'claimed' && sh.claimedBy
                    ? `${escapeHtml(sh.claimedBy.username)} (${formatDateTime(sh.claimedAt)})`
                    : formatDateTime(sh.createdAt);
                const revokeAction =
                  sh.status === 'pending'
                    ? `<button type="button" class="mini-revoke-btn" data-action="revoke-share" data-share-id="${escapeHtml(sh.id)}">폐기</button>`
                    : '';
                return `<div class="share-hist-line">
                  <span class="mono-val muted">${escapeHtml(sh.keyHint)}</span>
                  <span class="share-pill ${escapeHtml(sh.status)}">${st}</span>
                  <span class="share-who">${who}</span>
                  ${revokeAction}
                </div>`;
              })
              .join('')}
          </div>`
        : '';

    card.innerHTML = `
      <div class="card-head">
        <div class="card-title-group">
          <span class="env-dot ${escapeHtml(item.category)}"></span>
          <span class="card-name">${escapeHtml(item.title)}</span>
          ${item.note ? `<span class="card-sub-inline">${escapeHtml(item.note)}</span>` : ''}
        </div>
        <div class="card-head-right">
          ${headSummary}
          <span class="card-sub-inline">v${item.version}</span>
        </div>
      </div>
      <div class="card-details">
        <div class="card-meta-row">
          <div class="meta-items">
            <span>${CAT_LABELS[item.category] || item.category}</span>
            <span>KEK v${item.crypto.kekVersion}</span>
            <span class="${item.expired ? 'meta-warn' : ''}">${item.expired ? '만료됨' : formatShortDate(item.expiresAt)}</span>
          </div>
          <div class="card-actions">
            <button type="button" class="icon-btn accent" data-action="share" title="일회성 공유 키 발급">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                <line x1="22" y1="2" x2="11" y2="13"/>
                <polygon points="22 2 15 22 11 13 2 9 22 2"/>
              </svg>
            </button>
            <button type="button" class="icon-btn" data-action="decrypt" title="${decryptedVal ? '평문 숨기기' : '복호화 열람'}">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                ${
                  decryptedVal
                    ? '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><line x1="1" y1="1" x2="23" y2="23"/>'
                    : '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>'
                }
              </svg>
            </button>
            <button type="button" class="icon-btn" data-action="edit" title="인라인 편집">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/>
                <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>
              </svg>
            </button>
            <button type="button" class="icon-btn danger" data-action="delete" title="삭제">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                <polyline points="3 6 5 6 21 6"/>
                <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>
              </svg>
            </button>
          </div>
        </div>
        ${
          issuedKey
            ? `<div class="share-key-bar">
                <div class="share-key-info">
                  <span class="share-key-label">일회성 공유 키 (1회만 표시 · SecretDrop에서 입력)</span>
                  <code class="selectable share-key-code">${escapeHtml(issuedKey.shareKey)}</code>
                </div>
                <div class="share-key-btns">
                  <button type="button" class="icon-btn accent" data-action="copy-share" title="공유 키 복사">
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                  </button>
                  <button type="button" class="icon-btn" data-action="dismiss-share" title="닫기">
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
                  </button>
                </div>
              </div>`
            : ''
        }
        ${
          decryptedVal
            ? `<div class="decrypted-bar">
                <code class="selectable">${escapeHtml(decryptedVal)}</code>
                <button type="button" class="icon-btn" data-action="copy" title="복사">
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                </button>
              </div>`
            : ''
        }
        ${shareHistoryHtml}
      </div>
    `;

    // 0.6s Hover Progressive Disclosure
    let hoverTimer = null;
    card.addEventListener('mouseenter', () => {
      if (state.decryptedMap.has(item.id) || state.issuedKeyMap.has(item.id)) return;
      hoverTimer = setTimeout(() => card.classList.add('expanded'), 600);
    });
    card.addEventListener('mouseleave', () => {
      clearTimeout(hoverTimer);
      if (!state.decryptedMap.has(item.id) && !state.issuedKeyMap.has(item.id)) {
        card.classList.remove('expanded');
      }
    });

    card.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-action]');
      if (!btn) return;
      const action = btn.dataset.action;

      if (action === 'share') {
        try {
          const res = await api(`/api/items/${item.id}/share`, {
            method: 'POST',
            body: JSON.stringify({ expiresInMinutes: 60 }),
          });
          state.issuedKeyMap.set(item.id, {
            shareKey: res.shareKey,
            shareId: res.share.id,
          });
          await loadVault();
          showToast('일회성 공유 키 발급됨 (1회 열람 후 소진)');
        } catch (err) {
          showToast(`발급 실패: ${err.message}`);
        }
      } else if (action === 'copy-share') {
        const key = state.issuedKeyMap.get(item.id)?.shareKey || '';
        await navigator.clipboard?.writeText(key);
        showToast('공유 키가 클립보드에 복사됨');
      } else if (action === 'dismiss-share') {
        state.issuedKeyMap.delete(item.id);
        renderItems();
      } else if (action === 'revoke-share') {
        try {
          await api(`/api/shares/${btn.dataset.shareId}/revoke`, { method: 'POST' });
          await loadVault();
          showToast('공유 키 폐기됨');
        } catch (err) {
          showToast(`폐기 실패: ${err.message}`);
        }
      } else if (action === 'decrypt') {
        if (state.decryptedMap.has(item.id)) {
          state.decryptedMap.delete(item.id);
          renderItems();
          return;
        }
        try {
          const data = await api(`/api/items/${item.id}/decrypt`, { method: 'POST' });
          state.decryptedMap.set(item.id, data.plaintext);
          renderItems();
          showToast(`"${item.title}" 복호화됨`);
        } catch (err) {
          showToast(`복호화 실패: ${err.message}`);
        }
      } else if (action === 'copy') {
        await navigator.clipboard?.writeText(state.decryptedMap.get(item.id) || '');
        showToast('클립보드에 복사됨');
      } else if (action === 'edit') {
        state.editingId = item.id;
        renderItems();
      } else if (action === 'delete') {
        try {
          await api(`/api/items/${item.id}`, { method: 'DELETE' });
          state.decryptedMap.delete(item.id);
          state.issuedKeyMap.delete(item.id);
          await loadVault();
          showToast(`"${item.title}" 삭제됨`);
        } catch (err) {
          showToast(`삭제 실패: ${err.message}`);
        }
      }
    });

    els.itemsList.appendChild(card);
  }
}

async function loadVault() {
  const [itemsData, sharesData] = await Promise.all([api('/api/items'), api('/api/shares')]);
  state.kekVersion = itemsData.kekVersion;
  state.items = itemsData.items;
  state.shares = sharesData.shares;
  els.kekVersionBadge.textContent = `v${itemsData.kekVersion}`;
  renderSharesAudit();
  renderItems();
}

async function init() {
  try {
    const me = await api('/api/me');
    state.me = me;
    const idpLabel = me.user.idp === 'google' ? 'Google' : 'Keycloak';
    els.userIdentity.textContent = `${me.user.email || me.user.preferred_username} · ${idpLabel}`;
    els.peerLink.href = me.peerServiceUrl || 'http://localhost:3002';
    els.kekVersionBadge.textContent = `v${me.kekVersion}`;
    els.keyFingerprintBadge.textContent = me.keyFingerprint;
    els.oidcIdp.textContent = idpLabel;
    els.oidcSub.textContent = me.user.sub;
    els.oidcClaimsPre.textContent = JSON.stringify(me.claims || me.user, null, 2);
    await loadVault();
  } catch (err) {
    showToast(`초기화 오류: ${err.message}`);
  }
}

init();
