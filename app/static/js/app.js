document.addEventListener('DOMContentLoaded', () => {
  // Theme toggle
  document.querySelectorAll('[data-theme-toggle]').forEach(btn => {
    btn.addEventListener('click', () => {
      const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
      const next = isDark ? 'light' : 'dark';
      if (next === 'dark') {
        document.documentElement.setAttribute('data-theme', 'dark');
      } else {
        document.documentElement.removeAttribute('data-theme');
      }
      try { localStorage.setItem('tv_theme', next); } catch (e) {}
    });
  });

  // Explicit theme buttons (e.g. Profile appearance controls)
  document.querySelectorAll('[data-set-theme]').forEach(btn => {
    btn.addEventListener('click', () => {
      const next = btn.dataset.setTheme === 'dark' ? 'dark' : 'light';
      if (next === 'dark') {
        document.documentElement.setAttribute('data-theme', 'dark');
      } else {
        document.documentElement.removeAttribute('data-theme');
      }
      try { localStorage.setItem('tv_theme', next); } catch (e) {}
    });
  });

  // Dismissible flash alerts
  document.querySelectorAll('.flash-close').forEach(btn => {
    btn.addEventListener('click', () => btn.closest('.flash')?.remove());
  });

  // Upload file picker + drag-and-drop
  const fileInput = document.getElementById('file-input');
  const selectedFile = document.getElementById('selected-file');
  const dropZone = document.getElementById('drop-zone');
  const updateSelectedLabel = () => {
    if (!fileInput || !selectedFile) return;
    if (fileInput.files && fileInput.files.length) {
      const f = fileInput.files[0];
      const kb = (f.size / 1024).toFixed(1);
      const tooBig = f.size > 15 * 1024 * 1024;
      selectedFile.textContent = tooBig
        ? `${f.name} · ${kb} KB (exceeds 15 MB limit)`
        : `${f.name} · ${kb} KB`;
      selectedFile.style.color = tooBig ? '#d74b58' : '';
    } else {
      selectedFile.textContent = 'No file selected';
      selectedFile.style.color = '';
    }
  };
  if (fileInput) {
    fileInput.addEventListener('change', updateSelectedLabel);
  }
  if (dropZone && fileInput) {
    ['dragenter', 'dragover'].forEach(evt => {
      dropZone.addEventListener(evt, e => {
        e.preventDefault();
        dropZone.classList.add('dragover');
      });
    });
    ['dragleave', 'drop'].forEach(evt => {
      dropZone.addEventListener(evt, e => {
        e.preventDefault();
        dropZone.classList.remove('dragover');
      });
    });
    dropZone.addEventListener('drop', e => {
      if (e.dataTransfer && e.dataTransfer.files.length) {
        fileInput.files = e.dataTransfer.files;
        updateSelectedLabel();
      }
    });
  }

  // Confirmations
  document.querySelectorAll('form[data-confirm]').forEach(form => {
    form.addEventListener('submit', event => {
      if (!window.confirm(form.dataset.confirm)) event.preventDefault();
    });
  });

  // Dashboard live recent-documents filter
  document.querySelectorAll('[data-dash-search]').forEach(input => {
    input.addEventListener('input', () => {
      const q = input.value.trim().toLowerCase();
      document.querySelectorAll('#dash-recent-list .doc-row').forEach(row => {
        const name = row.dataset.docName || '';
        row.style.display = (!q || name.includes(q)) ? '' : 'none';
      });
    });
  });

  // Live table, grid & date-range filter
  const applyTableFilters = tableId => {
    const table = document.getElementById(tableId);
    if (!table) return;
    const searchInput = document.querySelector(`[data-table-search="${tableId}"]`);
    const activePill = document.querySelector(`[data-table-filter="${tableId}"] .filter-pill.active`);
    const query = (searchInput?.value || '').trim().toLowerCase();
    const kind = activePill?.dataset.filter || 'all';
    const startDate = tableId === 'audit-table' ? (document.getElementById('audit-start')?.value || '') : '';
    const endDate = tableId === 'audit-table' ? (document.getElementById('audit-end')?.value || '') : '';
    let visible = 0;
    table.querySelectorAll('tbody tr').forEach(row => {
      const hay = row.dataset.search || row.textContent.toLowerCase();
      const rowKind = row.dataset.kind || '';
      const rowDate = row.dataset.date || '';
      const matchSearch = !query || hay.includes(query);
      const matchKind = kind === 'all' || rowKind === kind;
      const matchStart = !startDate || (rowDate && rowDate >= startDate);
      const matchEnd = !endDate || (rowDate && rowDate <= endDate);
      const show = matchSearch && matchKind && matchStart && matchEnd;
      row.style.display = show ? '' : 'none';
      if (show) visible += 1;
    });
    if (tableId === 'docs-table') {
      document.querySelectorAll('#docs-grid .doc-card').forEach(card => {
        const hay = card.dataset.search || '';
        const cardKind = card.dataset.kind || '';
        const show = (!query || hay.includes(query)) && (kind === 'all' || cardKind === kind);
        card.style.display = show ? '' : 'none';
      });
    }
    const countId = searchInput?.dataset.countTarget;
    const countLabel = searchInput?.dataset.countLabel || 'item(s)';
    if (countId) {
      const el = document.getElementById(countId);
      if (el) el.textContent = `${visible} ${countLabel}`;
    }
  };

  document.getElementById('audit-start')?.addEventListener('change', () => applyTableFilters('audit-table'));
  document.getElementById('audit-end')?.addEventListener('change', () => applyTableFilters('audit-table'));
  document.getElementById('audit-date-clear')?.addEventListener('click', () => {
    const s = document.getElementById('audit-start');
    const e = document.getElementById('audit-end');
    if (s) s.value = '';
    if (e) e.value = '';
    applyTableFilters('audit-table');
  });

  // My Documents Grid / Table view switcher
  const docsGrid = document.getElementById('docs-grid');
  const docsTableWrap = document.getElementById('docs-table-wrap');
  document.querySelectorAll('[data-docs-view]').forEach(btn => {
    btn.addEventListener('click', () => {
      const mode = btn.dataset.docsView;
      document.querySelectorAll('[data-docs-view]').forEach(b => b.classList.toggle('active', b === btn));
      if (docsGrid) docsGrid.hidden = mode !== 'grid';
      if (docsTableWrap) docsTableWrap.hidden = mode !== 'table';
    });
  });

  // Profile left-sidebar tab switcher
  const profileTabs = document.querySelectorAll('[data-profile-tab]');
  const profilePanels = document.querySelectorAll('[data-profile-panel]');
  profileTabs.forEach(tab => {
    tab.addEventListener('click', () => {
      const target = tab.dataset.profileTab;
      profileTabs.forEach(t => t.classList.toggle('active', t === tab));
      profilePanels.forEach(p => p.classList.toggle('active', p.dataset.profilePanel === target));
    });
  });

  document.querySelectorAll('[data-table-search]').forEach(input => {
    input.addEventListener('input', () => applyTableFilters(input.dataset.tableSearch));
  });
  document.querySelectorAll('[data-table-filter]').forEach(group => {
    const tableId = group.dataset.tableFilter;
    group.querySelectorAll('.filter-pill').forEach(pill => {
      pill.addEventListener('click', () => {
        group.querySelectorAll('.filter-pill').forEach(p => p.classList.remove('active'));
        pill.classList.add('active');
        applyTableFilters(tableId);
      });
    });
  });

  // Copy link button
  document.querySelectorAll('[data-copy-url]').forEach(btn => {
    btn.addEventListener('click', async () => {
      const url = btn.dataset.copyUrl;
      const prev = btn.textContent;
      try {
        await navigator.clipboard.writeText(url);
        btn.textContent = 'Copied!';
        setTimeout(() => { btn.textContent = prev; }, 1600);
      } catch (e) {
        window.prompt('Copy link:', url);
      }
    });
  });

  // Password show/hide toggle
  document.querySelectorAll('.pw-toggle').forEach(btn => {
    btn.addEventListener('click', () => {
      const input = btn.parentElement?.querySelector('input');
      if (!input) return;
      const showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      btn.textContent = showing ? 'Show' : 'Hide';
    });
  });

  // Password strength meter
  document.querySelectorAll('[data-pw-strength]').forEach(input => {
    const meter = document.getElementById(input.dataset.pwStrength);
    if (!meter) return;
    const bar = meter.querySelector('.pw-meter-bar span');
    const label = meter.querySelector('small');
    input.addEventListener('input', () => {
      const v = input.value;
      let score = 0;
      if (v.length >= 10) score += 1;
      if (/[A-Z]/.test(v) && /[a-z]/.test(v)) score += 1;
      if (/\d/.test(v)) score += 1;
      if (/[^A-Za-z0-9]/.test(v)) score += 1;
      const widths = ['0%', '25%', '50%', '75%', '100%'];
      const colors = ['#dfe6f1', '#d74b58', '#e59524', '#3978ff', '#18a77a'];
      const texts = ['Use 10+ characters with letters, numbers & symbols', 'Weak — keep typing (min 10 chars)', 'Fair — add numbers or symbols', 'Good password', 'Strong password'];
      if (bar) {
        bar.style.width = v ? widths[score] : '0%';
        bar.style.backgroundColor = colors[score];
      }
      if (label) label.textContent = v ? texts[score] : texts[0];
    });
  });

  // Forgot-password resend link 30s countdown
  const resendBtn = document.getElementById('resend-link-btn');
  if (resendBtn) {
    let remaining = Number(resendBtn.dataset.cooldown || 30);
    const updateResendBtn = () => {
      if (remaining > 0) {
        resendBtn.disabled = true;
        resendBtn.classList.add('cooling');
        resendBtn.textContent = `Resend link in ${remaining}s`;
      } else {
        resendBtn.disabled = false;
        resendBtn.classList.remove('cooling');
        resendBtn.textContent = 'Resend link';
      }
    };
    updateResendBtn();
    const timer = setInterval(() => {
      remaining -= 1;
      updateResendBtn();
      if (remaining <= 0) clearInterval(timer);
    }, 1000);
  }

  // In-app document preview modal
  const modal = document.getElementById('preview-modal');
  const modalTitle = document.getElementById('preview-modal-title');
  const modalBody = document.getElementById('preview-modal-body');
  const modalNewTab = document.getElementById('preview-modal-newtab');
  const modalClose = document.getElementById('preview-modal-close');
  const modalCard = modal?.querySelector('.modal-card');
  let activeViewOnly = false;

  const setViewOnlyShield = (enabled, watermarkLabel = '') => {
    activeViewOnly = enabled;
    if (!modal || !modalBody || !modalCard) return;
    modalCard.classList.toggle('view-only-protected', enabled);
    modalBody.querySelectorAll('.modal-watermark').forEach(el => el.remove());
    if (enabled && watermarkLabel) {
      const wm = document.createElement('div');
      wm.className = 'modal-watermark';
      wm.setAttribute('aria-hidden', 'true');
      const stamp = `VIEW ONLY · ${watermarkLabel} · ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC`;
      for (let i = 0; i < 6; i += 1) {
        const span = document.createElement('span');
        span.textContent = stamp;
        wm.appendChild(span);
      }
      modalBody.appendChild(wm);
    }
  };

  const closeModal = () => {
    if (!modal) return;
    modal.hidden = true;
    setViewOnlyShield(false);
    modalBody?.classList.remove('blur-shield');
    if (modalBody) modalBody.innerHTML = '';
  };
  let pdfJsPromise = null;
  const loadPdfJs = () => {
    if (window.pdfjsLib) return Promise.resolve(window.pdfjsLib);
    if (pdfJsPromise) return pdfJsPromise;
    pdfJsPromise = new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = 'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js';
      s.onload = () => {
        if (window.pdfjsLib) {
          window.pdfjsLib.GlobalWorkerOptions.workerSrc = 'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js';
          resolve(window.pdfjsLib);
        } else {
          reject(new Error('pdfjsLib unavailable'));
        }
      };
      s.onerror = () => reject(new Error('Failed to load PDF.js'));
      document.head.appendChild(s);
    });
    return pdfJsPromise;
  };

  const renderPdfPreview = async (url, name, watermarkLabel = '') => {
    modalBody.innerHTML = '<div class="empty-inline"><b>Loading PDF preview...</b></div>';
    try {
      const pdfjs = await loadPdfJs();
      const resp = await fetch(url, { credentials: 'same-origin' });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const buf = await resp.arrayBuffer();
      const pdf = await pdfjs.getDocument({ data: buf }).promise;
      modalBody.innerHTML = '';
      if (activeViewOnly && watermarkLabel) {
        setViewOnlyShield(true, watermarkLabel);
      }
      const targetWidth = Math.max(280, Math.min(860, modalBody.clientWidth - 28));
      for (let pageNum = 1; pageNum <= pdf.numPages; pageNum += 1) {
        const page = await pdf.getPage(pageNum);
        const baseViewport = page.getViewport({ scale: 1 });
        const scale = targetWidth / baseViewport.width;
        const viewport = page.getViewport({ scale });
        const canvas = document.createElement('canvas');
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        canvas.width = Math.floor(viewport.width * dpr);
        canvas.height = Math.floor(viewport.height * dpr);
        canvas.style.width = `${Math.floor(viewport.width)}px`;
        canvas.style.height = `${Math.floor(viewport.height)}px`;
        canvas.className = 'pdf-page-canvas';
        const ctx = canvas.getContext('2d');
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        modalBody.appendChild(canvas);
        await page.render({ canvasContext: ctx, viewport }).promise;
        if (activeViewOnly && watermarkLabel) {
          ctx.save();
          ctx.globalAlpha = 0.16;
          ctx.fillStyle = '#1b3668';
          ctx.font = 'bold 16px sans-serif';
          ctx.translate(viewport.width / 2, viewport.height / 2);
          ctx.rotate(-0.45);
          ctx.textAlign = 'center';
          ctx.fillText(`VIEW ONLY · ${watermarkLabel}`, 0, 0);
          ctx.restore();
        }
      }
    } catch (err) {
      modalBody.innerHTML = `<iframe src="${url}" title="${name}"></iframe>`;
    }
  };

  document.querySelectorAll('[data-preview-url]').forEach(btn => {
    btn.addEventListener('click', () => {
      if (!modal || !modalBody) return;
      const url = btn.dataset.previewUrl;
      const name = btn.dataset.previewName || 'Document preview';
      const isViewOnly = btn.dataset.viewOnly === 'true';
      const watermarkLabel = btn.dataset.watermark || '';
      if (modalTitle) modalTitle.textContent = name;
      if (modalNewTab) {
        modalNewTab.href = url;
        modalNewTab.hidden = isViewOnly;
      }
      const ext = name.split('.').pop().toLowerCase();
      if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'ico', 'tif', 'tiff', 'avif'].includes(ext)) {
        modalBody.innerHTML = '';
        const img = document.createElement('img');
        img.src = url;
        img.alt = name;
        img.draggable = !isViewOnly;
        img.addEventListener('error', () => {
          modalBody.innerHTML = `<div class="empty-inline"><b>Preview unavailable</b><p style="margin:8px 0 0">This file is no longer available on the server. Please ask the owner to re-upload it.</p></div>`;
        });
        modalBody.appendChild(img);
        setViewOnlyShield(isViewOnly, watermarkLabel);
      } else if (ext === 'pdf') {
        setViewOnlyShield(isViewOnly, watermarkLabel);
        renderPdfPreview(url, name, watermarkLabel);
      } else if (['txt', 'csv', 'md', 'json', 'xml', 'rtf'].includes(ext)) {
        modalBody.innerHTML = '<div class="empty-inline"><b>Loading text preview...</b></div>';
        setViewOnlyShield(isViewOnly, watermarkLabel);
        fetch(url, { credentials: 'same-origin' })
          .then(resp => {
            if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
            return resp.text();
          })
          .then(text => {
            modalBody.innerHTML = '';
            const pre = document.createElement('pre');
            pre.className = 'text-preview-box';
            pre.textContent = text;
            modalBody.appendChild(pre);
            setViewOnlyShield(isViewOnly, watermarkLabel);
          })
          .catch(() => {
            modalBody.innerHTML = '<div class="empty-inline"><b>Preview unavailable</b><p style="margin:8px 0 0">Unable to load text preview.</p></div>';
          });
      } else {
        modalBody.innerHTML = `<div class="empty-inline"><b>Preview not supported for .${ext} files</b><p style="margin:8px 0 0">In-app preview supports PDF, images, and text files. Use Download when permitted.</p></div>`;
        setViewOnlyShield(isViewOnly, watermarkLabel);
      }
      modal.hidden = false;
    });
  });

  document.querySelectorAll('[data-preview-unsupported]').forEach(btn => {
    btn.addEventListener('click', () => {
      if (!modal || !modalBody) return;
      const name = btn.dataset.previewUnsupported || 'Document';
      if (modalTitle) modalTitle.textContent = name;
      if (modalNewTab) modalNewTab.hidden = true;
      modalBody.innerHTML = `<div class="empty-inline"><b>Preview isn't available for this file type</b><p style="margin:8px 0 0">Request download access from the document owner to open this file.</p></div>`;
      modal.hidden = false;
    });
  });

  // View-only capture/copy deterrents while modal is open
  modal?.addEventListener('contextmenu', e => {
    if (activeViewOnly) e.preventDefault();
  });
  modal?.addEventListener('dragstart', e => {
    if (activeViewOnly) e.preventDefault();
  });
  document.addEventListener('keydown', e => {
    if (!modal || modal.hidden || !activeViewOnly) return;
    const key = (e.key || '').toLowerCase();
    if (key === 'printscreen' || ((e.ctrlKey || e.metaKey) && ['s', 'p', 'c', 'u'].includes(key))) {
      e.preventDefault();
    }
  });
  window.addEventListener('blur', () => {
    if (modal && !modal.hidden && activeViewOnly) modalBody?.classList.add('blur-shield');
  });
  window.addEventListener('focus', () => {
    modalBody?.classList.remove('blur-shield');
  });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden && modal && !modal.hidden && activeViewOnly) {
      modalBody?.classList.add('blur-shield');
    } else if (!document.hidden) {
      modalBody?.classList.remove('blur-shield');
    }
  });
  modalClose?.addEventListener('click', closeModal);
  modal?.addEventListener('click', e => { if (e.target === modal) closeModal(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && modal && !modal.hidden) closeModal(); });

  // Landing interactive architecture tabs
  const showcaseTabs = document.querySelectorAll('[data-showcase-tab]');
  const showcasePanels = document.querySelectorAll('[data-showcase-panel]');
  showcaseTabs.forEach(tab => {
    tab.addEventListener('click', () => {
      const target = tab.dataset.showcaseTab;
      showcaseTabs.forEach(t => t.classList.toggle('active', t === tab));
      showcasePanels.forEach(p => p.classList.toggle('active', p.dataset.showcasePanel === target));
    });
  });

  // Scroll-reveal animation for landing sections
  const revealEls = document.querySelectorAll('.reveal');
  if (revealEls.length && 'IntersectionObserver' in window) {
    const observer = new IntersectionObserver(entries => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          entry.target.classList.add('visible');
          observer.unobserve(entry.target);
        }
      });
    }, { threshold: 0.12 });
    revealEls.forEach(el => observer.observe(el));
  } else {
    revealEls.forEach(el => el.classList.add('visible'));
  }

  // Full-screen workspace/public page backdrop subtle parallax
  const pageBackdrop = document.querySelector('.page-backdrop');
  if (pageBackdrop) {
    window.addEventListener('mousemove', e => {
      const rx = (e.clientX / window.innerWidth) - 0.5;
      const ry = (e.clientY / window.innerHeight) - 0.5;
      pageBackdrop.style.setProperty('--pbg-x', `${(-rx * 18).toFixed(1)}px`);
      pageBackdrop.style.setProperty('--pbg-y', `${(-ry * 18).toFixed(1)}px`);
    });
  }

  // Interactive auth background mesh, click pulses & 3D parallax visual
  const bgCanvas = document.getElementById('auth-bg-canvas');
  if (bgCanvas && bgCanvas.getContext) {
    const ctx = bgCanvas.getContext('2d');
    const stage = bgCanvas.parentElement;
    const stageBg = stage?.querySelector('.auth-stage-bg');
    const pointer = { x: -9999, y: -9999, active: false };
    let width = 0;
    let height = 0;
    let nodes = [];
    const pulses = [];

    const resizeCanvas = () => {
      if (!stage) return;
      width = bgCanvas.width = stage.clientWidth;
      height = bgCanvas.height = stage.clientHeight;
      const count = Math.min(54, Math.max(22, Math.floor((width * height) / 20000)));
      nodes = Array.from({ length: count }, () => ({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.45,
        vy: (Math.random() - 0.5) * 0.45,
        r: 1.6 + Math.random() * 2.0
      }));
    };

    resizeCanvas();
    window.addEventListener('resize', resizeCanvas);
    stage?.addEventListener('mousemove', e => {
      const rect = bgCanvas.getBoundingClientRect();
      pointer.x = e.clientX - rect.left;
      pointer.y = e.clientY - rect.top;
      pointer.active = true;
      if (stageBg && rect.width && rect.height) {
        const relX = (pointer.x / rect.width) - 0.5;
        const relY = (pointer.y / rect.height) - 0.5;
        stageBg.style.setProperty('--bg-x', `${(-relX * 22).toFixed(1)}px`);
        stageBg.style.setProperty('--bg-y', `${(-relY * 22).toFixed(1)}px`);
      }
    });
    stage?.addEventListener('mouseleave', () => {
      pointer.active = false;
      if (stageBg) {
        stageBg.style.setProperty('--bg-x', '0px');
        stageBg.style.setProperty('--bg-y', '0px');
      }
    });
    stage?.addEventListener('click', e => {
      if (e.target.closest('input, button, a, label, summary')) return;
      const rect = bgCanvas.getBoundingClientRect();
      const px = e.clientX - rect.left;
      const py = e.clientY - rect.top;
      pulses.push({ x: px, y: py, r: 8, alpha: 0.75 });
      nodes.forEach(n => {
        const dx = n.x - px;
        const dy = n.y - py;
        const dist = Math.hypot(dx, dy);
        if (dist > 1 && dist < 180) {
          n.vx += (dx / dist) * 0.9;
          n.vy += (dy / dist) * 0.9;
        }
      });
    });

    const drawMesh = () => {
      ctx.clearRect(0, 0, width, height);
      const dotColor = 'rgba(130, 186, 255, 0.68)';
      const lineRgb = '118, 178, 255';

      for (let p = pulses.length - 1; p >= 0; p--) {
        const pulse = pulses[p];
        pulse.r += 4.2;
        pulse.alpha *= 0.94;
        ctx.beginPath();
        ctx.arc(pulse.x, pulse.y, pulse.r, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(40, 209, 156, ${pulse.alpha.toFixed(3)})`;
        ctx.lineWidth = 1.6;
        ctx.stroke();
        if (pulse.alpha < 0.03) pulses.splice(p, 1);
      }

      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        n.vx *= 0.992;
        n.vy *= 0.992;
        if (Math.hypot(n.vx, n.vy) < 0.18) {
          n.vx += (Math.random() - 0.5) * 0.05;
          n.vy += (Math.random() - 0.5) * 0.05;
        }
        n.x += n.vx;
        n.y += n.vy;
        if (n.x < 0 || n.x > width) n.vx *= -1;
        if (n.y < 0 || n.y > height) n.vy *= -1;

        if (pointer.active) {
          const dx = pointer.x - n.x;
          const dy = pointer.y - n.y;
          const dist = Math.hypot(dx, dy);
          if (dist > 1 && dist < 175) {
            n.x += (dx / dist) * 0.42;
            n.y += (dy / dist) * 0.42;
          }
        }

        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = dotColor;
        ctx.fill();

        for (let j = i + 1; j < nodes.length; j++) {
          const m = nodes[j];
          const d = Math.hypot(n.x - m.x, n.y - m.y);
          if (d < 140) {
            const alpha = (1 - d / 140) * 0.25;
            ctx.beginPath();
            ctx.moveTo(n.x, n.y);
            ctx.lineTo(m.x, m.y);
            ctx.strokeStyle = `rgba(${lineRgb}, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1;
            ctx.stroke();
          }
        }

        if (pointer.active) {
          const dp = Math.hypot(n.x - pointer.x, n.y - pointer.y);
          if (dp < 180) {
            const alpha = (1 - dp / 180) * 0.45;
            ctx.beginPath();
            ctx.moveTo(n.x, n.y);
            ctx.lineTo(pointer.x, pointer.y);
            ctx.strokeStyle = `rgba(40, 209, 156, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1.15;
            ctx.stroke();
          }
        }
      }
      requestAnimationFrame(drawMesh);
    };
    requestAnimationFrame(drawMesh);
  }

  document.querySelectorAll('[data-parallax-panel]').forEach(panel => {
    const art = panel.querySelector('.auth-bg-art');
    const layers = panel.querySelectorAll('[data-parallax-layer]');
    panel.addEventListener('mousemove', e => {
      const rect = panel.getBoundingClientRect();
      const relX = (e.clientX - rect.left) / rect.width;
      const relY = (e.clientY - rect.top) / rect.height;
      panel.style.setProperty('--spot-x', `${(relX * 100).toFixed(1)}%`);
      panel.style.setProperty('--spot-y', `${(relY * 100).toFixed(1)}%`);
      const dx = relX - 0.5;
      const dy = relY - 0.5;
      panel.style.transform = `perspective(950px) rotateX(${(-dy * 4.5).toFixed(2)}deg) rotateY(${(dx * 4.5).toFixed(2)}deg)`;
      if (art) art.style.transform = `scale(1.08) translate3d(${(-dx * 16).toFixed(1)}px, ${(-dy * 16).toFixed(1)}px, 0)`;
      layers.forEach(layer => {
        const depth = Number(layer.dataset.parallaxLayer || 10);
        layer.style.transform = `translate3d(${(dx * depth).toFixed(1)}px, ${(dy * depth).toFixed(1)}px, 0)`;
      });
    });
    panel.addEventListener('mouseleave', () => {
      panel.style.transform = 'perspective(950px) rotateX(0deg) rotateY(0deg)';
      if (art) art.style.transform = 'scale(1.05)';
      layers.forEach(layer => { layer.style.transform = 'translate3d(0, 0, 0)'; });
    });
  });

  const vaultStatusText = document.getElementById('vault-status-text');
  const vaultPills = document.querySelectorAll('[data-vault-status]');
  vaultPills.forEach(pill => {
    const activate = () => {
      vaultPills.forEach(p => p.classList.remove('active'));
      pill.classList.add('active');
      if (vaultStatusText) vaultStatusText.textContent = pill.dataset.vaultStatus;
    };
    pill.addEventListener('click', activate);
    pill.addEventListener('mouseenter', activate);
  });

  // Landing page single-section switcher (Features / How it works / Security / Overview)
  const landingViews = document.querySelectorAll('[data-landing-view]');
  if (landingViews.length) {
    document.documentElement.classList.add('js-landing-tabs');
    const navHashLinks = document.querySelectorAll('.public-nav-links a[href*="#"], .hero-actions a[href*="#"]');
    const validViews = new Set(Array.from(landingViews).map(el => el.dataset.landingView));

    const showLandingView = (name, updateHash = true) => {
      const target = validViews.has(name) ? name : 'overview';
      landingViews.forEach(sec => {
        const isActive = sec.dataset.landingView === target;
        sec.classList.toggle('active', isActive);
        if (isActive) {
          sec.querySelectorAll('.reveal').forEach(r => r.classList.add('visible'));
          if (sec.classList.contains('reveal')) sec.classList.add('visible');
        }
      });
      navHashLinks.forEach(link => {
        const hash = (link.getAttribute('href') || '').split('#')[1] || '';
        link.classList.toggle('active', hash === target);
      });
      if (updateHash) {
        const nextUrl = target === 'overview' ? window.location.pathname : `#${target}`;
        history.replaceState(null, '', nextUrl);
      }
      window.scrollTo({ top: 0, behavior: 'smooth' });
    };

    navHashLinks.forEach(link => {
      link.addEventListener('click', e => {
        const hash = (link.getAttribute('href') || '').split('#')[1];
        if (hash && validViews.has(hash)) {
          e.preventDefault();
          showLandingView(hash, true);
        }
      });
    });

    document.querySelectorAll('[data-landing-target]').forEach(btn => {
      btn.addEventListener('click', () => showLandingView(btn.dataset.landingTarget, true));
    });

    const brandLink = document.querySelector('.public-nav .brand');
    if (brandLink) {
      brandLink.addEventListener('click', e => {
        e.preventDefault();
        showLandingView('overview', true);
      });
    }

    const initialHash = window.location.hash.replace('#', '');
    showLandingView(validViews.has(initialHash) ? initialHash : 'overview', false);
  }

  // Live recipient email & name lookup (only after user starts typing)
  document.querySelectorAll('[data-recipient-lookup]').forEach(box => {
    const endpoint = box.dataset.recipientLookup;
    const input = box.querySelector('input[name="email"]');
    const list = box.querySelector('.lookup-suggestions');
    const status = box.querySelector('.lookup-status');
    if (!endpoint || !input || !list || !status) return;

    let timer = null;
    let reqSeq = 0;

    const clearLookup = () => {
      list.innerHTML = '';
      list.hidden = true;
    };

    const setStatus = (text, kind = '') => {
      status.textContent = text;
      status.className = `lookup-status${kind ? ' ' + kind : ''}`;
    };

    input.addEventListener('input', () => {
      clearTimeout(timer);
      const q = input.value.trim();
      if (q.length < 2) {
        clearLookup();
        setStatus('');
        return;
      }
      timer = setTimeout(async () => {
        const mySeq = ++reqSeq;
        try {
          const resp = await fetch(`${endpoint}?q=${encodeURIComponent(q)}`, { credentials: 'same-origin' });
          if (!resp.ok || mySeq !== reqSeq) return;
          const data = await resp.json();
          const matches = data.matches || [];
          const lowerQ = q.toLowerCase();
          const exact = matches.find(m => m.email.toLowerCase() === lowerQ);
          if (exact) {
            setStatus(`✓ Registered account: ${exact.name} (${exact.email})`, 'ok');
          } else if (matches.length) {
            setStatus(`${matches.length} matching account(s) — select below`, '');
          } else {
            setStatus('No registered account matches that input.', 'miss');
          }

          list.innerHTML = '';
          if (matches.length && !exact) {
            matches.forEach(m => {
              const item = document.createElement('button');
              item.type = 'button';
              item.className = 'lookup-item';
              item.innerHTML = `<b></b><small></small>`;
              item.querySelector('b').textContent = m.name;
              item.querySelector('small').textContent = m.email;
              item.addEventListener('click', () => {
                input.value = m.email;
                clearLookup();
                setStatus(`✓ Registered account: ${m.name} (${m.email})`, 'ok');
              });
              list.appendChild(item);
            });
            list.hidden = false;
          } else {
            list.hidden = true;
          }
        } catch (err) {
          clearLookup();
        }
      }, 180);
    });

    document.addEventListener('click', e => {
      if (!box.contains(e.target)) list.hidden = true;
    });
  });
});
