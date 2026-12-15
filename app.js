(() => {
  const MAX_IMAGE_BYTES = 40 * 1024;
  const MAX_IMAGE_PARTS = 32;
  const MAX_MESSAGE_PARTS = 10000;
  const MAX_SOURCE_IMAGE_BYTES = 20 * 1024 * 1024;
  const MAX_EDITOR_DIMENSION = 1200;
  const MAX_EDITOR_HISTORY = 6;
  const IMAGE_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif']);
  const OUTPUT_IMAGE_TYPE = 'image/webp';
  const MAX_IMAGE_DIMENSION = 640;

  // Relay publik gratis berbasis pub/sub HTTP. Bisa diganti dengan server ntfy sendiri.
  const SERVER = 'https://ntfy.sh';
  const MAX_BODY = 3800; // batas ntfy 4096 byte (payload base64 per potongan)
  const CHUNK_TTL = 120000; // gabungkan potongan selama maks 120 detik
  // Batas bawah untuk penghitung karakter di UI. Batas ATAS sebenarnya tidak
  // tetap: sepanjang potongan masih bisa terkirim & tergabung, kirim terus.
  const SOFT_WARN_CHARS = 2000;
  const EDIT_WINDOW_MS = 15 * 60 * 1000;

  const $ = (s) => document.querySelector(s);
  const home = $('#home'), room = $('#room');
  const nameInput = $('#nameInput'), codeInput = $('#codeInput');
  const messagesEl = $('#messages'), textInput = $('#textInput');
  const statusDot = $('#statusDot');
  const imageEditor = $('#imageEditor'), editorCanvas = $('#editorCanvas');
  const editorContext = editorCanvas.getContext('2d');
  const editorCanvasWrap = $('#editorCanvasWrap'), editorCropSelection = $('#editorCropSelection');
  const editorText = $('#editorText'), undoImageEdit = $('#undoImageEdit');
  const imageViewer = $('#imageViewer'), imageViewerImage = $('#imageViewerImage');
  const imageViewerClose = $('#closeImageViewer'), imageViewerZoom = $('#zoomImage');

  const enc = new TextEncoder(), dec = new TextDecoder();
  let state = { code: null, topic: null, key: null, es: null, seen: new Set(), pending: new Map(), messages: new Map() };
  let imageEditorState = null;

  // ---------- pemotongan pesan panjang ----------
  // Batas ntfy ±4096 byte per request, dan ciphertext AES-GCM tidak bisa
  // dipotong-potong sembarangan. Jadi teks dipecah DULU (per karakter), tiap
  // potongan dienkripsi & dikirim sebagai satu POST terpisah, lalu penerima
  // menggabungkannya kembali menjadi satu pesan utuh.

  // Estimasi panjang payload base64 (iv+ciphertext+tag) untuk JSON sepanjang n byte.
  const b64LenForBytes = (n) => Math.ceil((12 + n + 16) / 3) * 4;
  const bytesOf = (s) => enc.encode(s).length;

  // Cari ukuran potongan terbesar (<= hi) yang payload-nya masih < MAX_BODY,
  // termasuk overhead JSON pembungkusnya ({text, from, cid, mid, part, total}).
  function fitChunkSize(text, metaBytes, lo, hi) {
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (b64LenForBytes(bytesOf(text.slice(0, mid)) + metaBytes) < MAX_BODY) lo = mid;
      else hi = mid - 1;
    }
    return Math.max(lo, 1);
  }

  function splitText(text, metaBytes) {
    const parts = [];
    let rest = text;
    while (bytesOf(rest) + metaBytes >= MAX_BODY) {
      const size = fitChunkSize(rest, metaBytes, 1, rest.length);
      // jangan potong pasangan surrogate (emoji/karakter Unicode di atas U+FFFF)
      const last = rest.charCodeAt(size - 1);
      const cut = (last >= 0xd800 && last <= 0xdbff) ? size - 1 : size;
      parts.push(rest.slice(0, cut));
      rest = rest.slice(cut);
    }
    if (rest) parts.push(rest);
    return parts;
  }

  // Kirim satu potongan. Return true = terkirim; false = server menolak karena
  // payload kebesaran (panggilan harus memotong ulang teks & mengirim ulang).
  async function postChunk(body) {
    const res = await fetch(`${SERVER}/${state.topic}`, { method: 'POST', body });
    if (res.ok) return true;
    if (res.status === 400 || res.status === 413) return false;
    throw new Error(res.status); // error jaringan/server lain -> bukan soal ukuran
  }

  async function sendMessageChunks(parts, from, msgId, total, extra = {}) {
    for (let i = 0; i < parts.length; i++) {
      const body = await encrypt({
        text: parts[i], from, cid: clientId,
        ...extra,
        ...(total > 1 || extra.image ? { mid: msgId, part: i, total } : {})
      });
      if (body.length > MAX_BODY) throw new Error('chunk terlalu besar');
      const ok = await postChunk(body);
      if (!ok) throw new Error('over');
    }
  }

  // Hitung potongan dengan asumsi JSON pembungkus paling buruk (paling panjang),
  // lalu verifikasi payload asli tiap potongan — perkecil & ulangi jika kebesaran.
  async function buildParts(text, from, metaBytes, extra = {}) {
    if (metaBytes === undefined) metaBytes = 256 + clientId.length + from.length;
    for (;;) {
      const parts = splitText(text, metaBytes);
      const msgId = crypto.randomUUID();
      // total bisa bertambah saat potongan dikecilkan -> pakai angka terburuk: 999
      const worstTotal = String(Math.max(parts.length, 999));
      try {
        for (const p of parts) {
          const body = await encrypt({
            text: p, from, cid: clientId,
            ...extra,
            ...(parts.length > 1 || extra.image ? { mid: msgId, part: 999, total: worstTotal } : {})
          });
          if (body.length > MAX_BODY) throw new Error('over');
        }

        return parts;
      } catch (_) {
        if (metaBytes <= 64) throw new Error('split gagal');
        metaBytes *= 2; // conservative: perkecil ukuran potongan
      }
    }
  }

  async function compressImage(file) {
    const bitmap = await createImageBitmap(file);
    try {
      const canvas = document.createElement('canvas');
      const context = canvas.getContext('2d');
      if (!context) throw new Error('image_compression_failed');
      const scale = Math.min(1, MAX_IMAGE_DIMENSION / Math.max(bitmap.width, bitmap.height));

      let factor = scale;
      while (true) {
        canvas.width = Math.max(1, Math.round(bitmap.width * factor));
        canvas.height = Math.max(1, Math.round(bitmap.height * factor));
        context.clearRect(0, 0, canvas.width, canvas.height);
        context.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
        for (const quality of [0.8, 0.65, 0.5, 0.35, 0.25]) {
          const blob = await new Promise((resolve) => canvas.toBlob(resolve, OUTPUT_IMAGE_TYPE, quality));
          if (blob?.type !== OUTPUT_IMAGE_TYPE) throw new Error('webp_not_supported');
          if (blob.size <= MAX_IMAGE_BYTES) return blob;
        }
        if (factor <= 0.1) break;
        factor = Math.max(0.1, factor * 0.8);
      }
      throw new Error('image_compression_failed');
    } finally {
      bitmap.close();
    }
  }

  async function sendPayloadWithRetry(text, from, metadata = {}) {
    let metaBytes = 512 + clientId.length + from.length + bytesOf(JSON.stringify(metadata));
    for (let attempt = 0; ; attempt++) {
      const id = crypto.randomUUID();
      const extra = { ...metadata, id };
      const parts = await buildParts(text, from, metaBytes, extra);
      try {
        if (parts.length === 1 && !extra.image) {
          const body = await encrypt({ text, from, cid: clientId, ...extra });
          if (!(await postChunk(body))) throw new Error('over');
        } else {
          await sendMessageChunks(parts, from, crypto.randomUUID(), parts.length, extra);
        }
        return { id, partCount: parts.length };
      } catch (error) {
        if (error.message !== 'over' || attempt >= 3) throw error;
        metaBytes = Math.min(metaBytes * 2, 8192);
        await new Promise((resolve) => setTimeout(resolve, 400));
      }
    }
  }

  // Kumpulkan potongan-potongan dari satu pesan panjang, gabung saat lengkap.
  // Jika terdeteksi ada bagian yang hilang (mis. karena sisi pengirim memakai
  // estimasi metadata yang meleset), beri tahu lewat status "⏳ menunggu…" dan
  // biarkan buffer lama kedaluwarsa; pengirim akan mengirim ulang dengan msgId
  // baru, dan penerima membuat buffer baru untuk msgId tersebut.
  function collectPart(p, unixTime) {
    const mid = p.mid;
    const part = Number(p.part);
    const total = Number(p.total);
    if (!Number.isInteger(part) || !Number.isInteger(total) ||
        total < 1 || total > MAX_MESSAGE_PARTS || part >= total) return;
    if (p.type === 'edit' && typeof p.editOf !== 'string') return;
    if (p.image && (p.image.type !== OUTPUT_IMAGE_TYPE ||
        !Number.isInteger(p.image.size) || p.image.size < 1 ||
        p.image.size > MAX_IMAGE_BYTES || total > MAX_IMAGE_PARTS)) return;
    let buf = state.pending.get(mid);
    const expire = (b) => {
      // msgId membedakan pesan, jadi kedaluwarsakan buffer ini saja.
      const stale = b.count < b.parts.length;
      for (const [k, v] of [...state.pending]) {
        if (v === b) {
          clearTimeout(v.timer);
          state.pending.delete(k);
        }
      }
      if (stale) toast('Potongan pesan tidak lengkap — pengirim mengirim ulang…');
      updatePendingLabel();
    };
    if (!buf) {
      buf = {
        parts: new Array(total), count: 0, t: Date.now(), timer: null,
        image: p.image || null, id: p.id, type: p.type, editOf: p.editOf,
        from: p.from, cid: p.cid
      };
      state.pending.set(mid, buf);
      buf.timer = setTimeout(() => expire(buf), CHUNK_TTL);
    } else {
      if (buf.id !== p.id || buf.type !== p.type || buf.editOf !== p.editOf ||
          buf.from !== p.from || buf.cid !== p.cid ||
          (buf.image && (buf.image.type !== p.image?.type || buf.image.size !== p.image?.size))) return;
      if (total > buf.parts.length) {
        // ternyata jumlah potongan lebih banyak dari perkiraan awal
        buf.parts.length = total;
      }
    }
    if (Date.now() - buf.t >= CHUNK_TTL) {
      // sudah lewat masa berlaku -> sebagian isi mungkin terbuang; jalankan
      // kedaluwarsa sekarang supaya status jujur & pengirim mengirim ulang
      expire(buf);
      return;
    }
    if (buf.parts[part] === undefined) {
      buf.parts[part] = p.text;
      buf.count++;
    }
    if (buf.count === buf.parts.length) {
      clearTimeout(buf.timer);
      state.pending.delete(mid);
      if (buf.image) {
        addMessage({ id: buf.id, image: { ...buf.image, data: buf.parts.join('') }, from: buf.from, cid: buf.cid }, unixTime);
      } else if (buf.type === 'edit') {
        applyEdit({ type: 'edit', editOf: buf.editOf, text: buf.parts.join(''), from: buf.from, cid: buf.cid });
      } else {
        addMessage({ id: buf.id, text: buf.parts.join(''), from: buf.from, cid: buf.cid }, unixTime);
      }
    }
    updatePendingLabel();
  }

  // Label kecil di bawah composer: ada pesan panjang yang masih menunggu
  // potongan sisanya (atau terdeteksi tidak lengkap -> sedang dikirim ulang).
  function updatePendingLabel() {
    const el = $('#pendingCount');
    if (!el) return;
    const n = state.pending.size;
    el.textContent = n ? `⏳ ${n} pesan panjang menunggu potongan…` : '';
  }

  // ---------- util ----------
  const clientId = (() => {
    let id = localStorage.getItem('tr-cid');
    if (!id) { id = crypto.randomUUID(); localStorage.setItem('tr-cid', id); }
    return id;
  })();

  nameInput.value = localStorage.getItem('tr-name') || '';
  nameInput.addEventListener('input', () => localStorage.setItem('tr-name', nameInput.value.trim()));

  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => t.classList.remove('show'), 1800);
  }

  const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
  const b64 = (bytes) => {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return btoa(binary);
  };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

  function normalize(code) {
    return code.toLowerCase().replace(/[^a-z0-9]/g, '');
  }

  function randomCode() {
    const alphabet = 'abcdefghjkmnpqrstuvwxyz23456789'; // tanpa karakter yang mirip
    const bytes = crypto.getRandomValues(new Uint8Array(10));
    const s = [...bytes].map((b) => alphabet[b % alphabet.length]).join('');
    return s.slice(0, 5) + '-' + s.slice(5);
  }

  // ---------- crypto ----------
  async function deriveKeys(code) {
    const norm = normalize(code);
    const hash = await crypto.subtle.digest('SHA-256', enc.encode('topic:' + norm));
    const topic = 'tr-' + hex(hash).slice(0, 32); // kode asli tidak pernah dikirim ke server
    const base = await crypto.subtle.importKey('raw', enc.encode(norm), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: enc.encode('textroom-v1'), iterations: 100000, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
    return { topic, key };
  }

  async function encrypt(obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv }, state.key, enc.encode(JSON.stringify(obj))
    ));
    const out = new Uint8Array(iv.length + ct.length);
    out.set(iv); out.set(ct, iv.length);
    return b64(out);
  }

  async function decrypt(str) {
    const raw = unb64(str);
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: raw.slice(0, 12) }, state.key, raw.slice(12)
    );
    return JSON.parse(dec.decode(pt));
  }

  // ---------- room ----------
  async function joinRoom(rawCode) {
    const code = rawCode.trim();
    if (normalize(code).length < 4) { toast('Kode room minimal 4 karakter'); return; }
    leaveRoom(true);

    const { topic, key } = await deriveKeys(code);
    state = { code, topic, key, es: null, seen: new Set(), pending: new Map(), messages: new Map() };

    $('#roomCode').textContent = code;
    messagesEl.innerHTML = '<div class="empty">Belum ada pesan. Kirim yang pertama!</div>';
    home.classList.add('hidden');
    room.classList.remove('hidden');
    history.replaceState(null, '', '#' + encodeURIComponent(code));
    connect();
    textInput.focus();
  }

  function connect() {
    statusDot.className = 'dot';
    const es = new EventSource(`${SERVER}/${state.topic}/sse?since=all`);
    state.es = es;
    es.onopen = () => (statusDot.className = 'dot on');
    es.onerror = () => (statusDot.className = 'dot off'); // EventSource reconnect otomatis
    es.onmessage = async (ev) => {
      try {
        const m = JSON.parse(ev.data);
        if (m.event !== 'message' || state.seen.has(m.id)) return;
        state.seen.add(m.id);
        const payload = await decrypt(m.message);
        if (typeof payload.mid === 'string' && Number.isInteger(payload.part)) {
          collectPart(payload, m.time); // bagian dari pesan panjang -> tunggu lengkap
        } else if (payload.type === 'edit') {
          applyEdit(payload);
        } else {
          addMessage(payload, m.time);
        }
      } catch (_) { /* bukan pesan valid / kunci salah -> abaikan */ }
    };
  }

  function leaveRoom(silent) {
    if (state.es) state.es.close();
    closeImageEditor();
    closeImageViewer();
    cleanupImageUrls();
    state = { code: null, topic: null, key: null, es: null, seen: new Set(), pending: new Map(), messages: new Map() };
    if (!silent) {
      room.classList.add('hidden');
      home.classList.remove('hidden');
      history.replaceState(null, '', location.pathname);
    }
  }

  // ---------- render ----------
  function linkify(container, text) {
    const re = /(https?:\/\/[^\s<>"]+)/g;
    text.split(re).forEach((part, i) => {
      if (i % 2 === 1) {
        const a = document.createElement('a');
        a.href = part; a.textContent = part; a.target = '_blank'; a.rel = 'noopener noreferrer';
        container.appendChild(a);
      } else if (part) {
        container.appendChild(document.createTextNode(part));
      }
    });
  }

  function renderMessageBody(record) {
    const body = record.element.querySelector('.body');
    body.replaceChildren();
    if (record.payload.text) linkify(body, record.payload.text);
    if (record.payload.image) {
      const image = document.createElement('img');
      image.className = 'attachment-image';
      image.alt = 'Gambar WebP kecil';
      image.loading = 'lazy';
      image.onclick = () => openImageViewer(image.dataset.objectUrl, image.alt);
      body.appendChild(image);
      loadImage(image, record.payload.image, state.key);
    }
  }

  function addMessage(p, unixTime) {
    if (p.id && state.messages.has(p.id)) return;
    const empty = messagesEl.querySelector('.empty');
    if (empty) empty.remove();

    const nearBottom = messagesEl.scrollHeight - messagesEl.scrollTop - messagesEl.clientHeight < 120;

    const wrap = document.createElement('div');
    wrap.className = 'msg' + (p.cid === clientId ? ' mine' : '');
    const record = { payload: p, element: wrap, unixTime, editing: false };

    const meta = document.createElement('div');
    meta.className = 'meta';
    const time = new Date(unixTime * 1000).toLocaleTimeString('id-ID', { hour: '2-digit', minute: '2-digit' });
    meta.append(document.createTextNode(`${p.from || 'Anonim'} · ${time}`));
    if (p.id && p.cid === clientId && p.text && Date.now() - unixTime * 1000 <= EDIT_WINDOW_MS) {
      const edit = document.createElement('button');
      edit.className = 'copy edit-message';
      edit.type = 'button';
      edit.textContent = 'Edit';
      edit.onclick = () => startEditing(record, edit);
      meta.appendChild(edit);
    }
    if (p.text) {
      const copy = document.createElement('button');
      copy.className = 'copy'; copy.type = 'button'; copy.textContent = 'Salin';
      copy.onclick = () => navigator.clipboard.writeText(p.text).then(() => toast('Tersalin'));
      meta.appendChild(copy);
    }

    const body = document.createElement('div');
    body.className = 'body';
    wrap.append(meta, body);
    renderMessageBody(record);
    messagesEl.appendChild(wrap);
    if (p.id) state.messages.set(p.id, record);
    if (nearBottom || p.cid === clientId) messagesEl.scrollTop = messagesEl.scrollHeight;
  }

  function startEditing(record, editButton) {
    if (record.editing) return;
    if (Date.now() - record.unixTime * 1000 > EDIT_WINDOW_MS) {
      editButton.remove();
      toast('Batas edit 15 menit sudah lewat');
      return;
    }

    record.editing = true;
    const body = record.element.querySelector('.body');
    const editor = document.createElement('textarea');
    editor.className = 'message-editor';
    editor.value = record.payload.text;
    editor.rows = Math.min(8, Math.max(2, editor.value.split('\n').length));

    const actions = document.createElement('div');
    actions.className = 'edit-actions';
    const save = document.createElement('button');
    save.type = 'button';
    save.className = 'primary';
    save.textContent = 'Simpan';
    const cancel = document.createElement('button');
    cancel.type = 'button';
    cancel.textContent = 'Batal';
    actions.append(save, cancel);
    body.replaceChildren(editor, actions);
    editor.focus();

    cancel.onclick = () => {
      record.editing = false;
      renderMessageBody(record);
    };
    save.onclick = async () => {
      const text = editor.value.trim();
      if (!text) { toast('Pesan tidak boleh kosong'); return; }
      if (text === record.payload.text) {
        record.editing = false;
        renderMessageBody(record);
        return;
      }
      if (Date.now() - record.unixTime * 1000 > EDIT_WINDOW_MS) {
        record.editing = false;
        renderMessageBody(record);
        editButton.remove();
        toast('Batas edit 15 menit sudah lewat');
        return;
      }

      save.disabled = true;
      try {
        await sendPayloadWithRetry(text, record.payload.from || 'Anonim', {
          type: 'edit',
          editOf: record.payload.id
        });
        applyEdit({ type: 'edit', editOf: record.payload.id, text, cid: clientId });
      } catch (error) {
        toast(error.message === 'over' ? 'Pesan edit terlalu besar untuk relay' : 'Gagal mengirim edit');
        save.disabled = false;
      }
    };
  }

  function applyEdit(payload) {
    if (typeof payload.editOf !== 'string' || typeof payload.text !== 'string') return;
    const record = state.messages.get(payload.editOf);
    if (!record || record.payload.cid !== payload.cid) return;

    record.payload.text = payload.text;
    record.editing = false;
    renderMessageBody(record);
    const meta = record.element.querySelector('.meta');
    if (!meta.querySelector('.edited-label')) {
      const label = document.createElement('span');
      label.className = 'edited-label';
      label.textContent = 'diedit';
      meta.appendChild(label);
    }
  }

  function openImageViewer(url, alt) {
    if (!url) return;
    imageViewerImage.src = url;
    imageViewerImage.alt = alt;
    imageViewerImage.classList.remove('zoomed');
    imageViewerZoom.textContent = 'Perbesar';
    imageViewer.classList.remove('hidden');
    document.body.classList.add('viewer-open');
    imageViewerClose.focus();
  }

  function closeImageViewer() {
    imageViewer.classList.add('hidden');
    imageViewerImage.removeAttribute('src');
    imageViewerImage.classList.remove('zoomed');
    imageViewerZoom.textContent = 'Perbesar';
    document.body.classList.remove('viewer-open');
  }

  async function editViewedImage() {
    const url = imageViewerImage.src;
    if (!url || imageViewer.classList.contains('hidden')) return;
    const button = $('#editViewedImage');
    button.disabled = true;
    try {
      const response = await fetch(url);
      if (!response.ok) throw new Error('image_source_unavailable');
      const image = await response.blob();
      if (!image.size) throw new Error('empty_image');
      closeImageViewer();
      await openImageEditor(image);
    } catch (error) {
      toast('Gambar tidak bisa dibuka untuk diedit');
    } finally {
      button.disabled = false;
    }
  }

  function cleanupImageUrls() {
    for (const image of messagesEl.querySelectorAll('.attachment-image')) {
      if (image.dataset.objectUrl) URL.revokeObjectURL(image.dataset.objectUrl);
      image.removeAttribute('src');
      delete image.dataset.objectUrl;
    }
  }

  async function loadImage(image, payload, roomKey) {
    try {
      if (payload.type !== OUTPUT_IMAGE_TYPE ||
          !Number.isInteger(payload.size) ||
          payload.size < 1 ||
          payload.size > MAX_IMAGE_BYTES) {
        throw new Error('invalid_attachment_size');
      }
      const encrypted = unb64(payload.data);
      if (encrypted.length < 29 || encrypted.length > MAX_IMAGE_BYTES + 28) {
        throw new Error('invalid_attachment_size');
      }
      const clear = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: encrypted.slice(0, 12) },
        roomKey,
        encrypted.slice(12)
      );
      if (clear.byteLength !== payload.size) throw new Error('invalid_attachment_size');
      const url = URL.createObjectURL(new Blob([clear], { type: payload.type }));
      if (!image.isConnected || roomKey !== state.key) {
        URL.revokeObjectURL(url);
        return;
      }
      image.dataset.objectUrl = url;
      image.src = url;
    } catch (error) {
      image.alt = 'Gambar tidak dapat dibuka';
      toast('Gagal membuka gambar');
    }
  }

  // ---------- editor gambar sebelum kirim ----------
  function editorPoint(event) {
    const rect = editorCanvas.getBoundingClientRect();
    return {
      x: Math.max(0, Math.min(editorCanvas.width, (event.clientX - rect.left) * editorCanvas.width / rect.width)),
      y: Math.max(0, Math.min(editorCanvas.height, (event.clientY - rect.top) * editorCanvas.height / rect.height))
    };
  }

  function saveEditorHistory() {
    const history = imageEditorState.history;
    history.push({
      width: editorCanvas.width,
      height: editorCanvas.height,
      pixels: editorContext.getImageData(0, 0, editorCanvas.width, editorCanvas.height)
    });
    if (history.length > MAX_EDITOR_HISTORY) history.shift();
    undoImageEdit.disabled = history.length <= 1;
  }

  function updateCropSelection() {
    const selection = imageEditorState?.selection;
    if (!selection) {
      editorCropSelection.classList.add('hidden');
      $('#applyImageCrop').classList.add('hidden');
      return;
    }
    const rect = editorCanvas.getBoundingClientRect();
    const wrapRect = editorCanvasWrap.getBoundingClientRect();
    const scaleX = rect.width / editorCanvas.width;
    const scaleY = rect.height / editorCanvas.height;
    editorCropSelection.style.left = `${rect.left - wrapRect.left + Math.min(selection.x1, selection.x2) * scaleX}px`;
    editorCropSelection.style.top = `${rect.top - wrapRect.top + Math.min(selection.y1, selection.y2) * scaleY}px`;
    editorCropSelection.style.width = `${Math.abs(selection.x2 - selection.x1) * scaleX}px`;
    editorCropSelection.style.height = `${Math.abs(selection.y2 - selection.y1) * scaleY}px`;
    editorCropSelection.classList.remove('hidden');
    $('#applyImageCrop').classList.toggle(
      'hidden',
      Math.abs(selection.x2 - selection.x1) < 10 || Math.abs(selection.y2 - selection.y1) < 10
    );
  }

  function selectEditorTool(tool) {
    if (!imageEditorState) return;
    imageEditorState.tool = tool;
    document.querySelectorAll('.editor-tool').forEach((button) => {
      button.setAttribute('aria-pressed', String(button.dataset.tool === tool));
    });
    editorText.classList.toggle('hidden', tool !== 'text');
    if (tool !== 'crop') {
      imageEditorState.selection = null;
      updateCropSelection();
    }
    if (tool === 'text') editorText.focus();
  }

  function addEditorText(point) {
    const text = editorText.value.trim();
    if (!text) {
      toast('Ketik teks dulu');
      editorText.focus();
      return;
    }
    const size = Math.max(20, Number($('#editorSize').value) * 3);
    const lineHeight = size * 1.25;
    const x = Math.min(point.x, Math.max(0, editorCanvas.width - 20));
    editorContext.font = `700 ${size}px system-ui, sans-serif`;
    editorContext.textBaseline = 'top';
    const maxWidth = Math.max(20, editorCanvas.width - x - 12);
    const lines = [];
    for (const paragraph of text.split('\n')) {
      let line = '';
      for (const word of paragraph.split(/\s+/)) {
        const next = line ? `${line} ${word}` : word;
        if (line && editorContext.measureText(next).width > maxWidth) {
          lines.push(line);
          line = word;
        } else {
          line = next;
        }
      }
      lines.push(line);
    }
    const y = Math.max(0, Math.min(point.y, editorCanvas.height - lines.length * lineHeight));
    editorContext.lineJoin = 'round';
    editorContext.lineWidth = Math.max(3, size / 7);
    editorContext.strokeStyle = '#111318';
    editorContext.fillStyle = $('#editorColor').value;
    lines.forEach((line, index) => {
      const lineY = y + index * lineHeight;
      editorContext.strokeText(line, x, lineY, maxWidth);
      editorContext.fillText(line, x, lineY, maxWidth);
    });
    saveEditorHistory();
  }

  function applyEditorCrop() {
    const selection = imageEditorState?.selection;
    if (!selection) return;
    const x = Math.max(0, Math.floor(Math.min(selection.x1, selection.x2)));
    const y = Math.max(0, Math.floor(Math.min(selection.y1, selection.y2)));
    const width = Math.min(editorCanvas.width - x, Math.ceil(Math.abs(selection.x2 - selection.x1)));
    const height = Math.min(editorCanvas.height - y, Math.ceil(Math.abs(selection.y2 - selection.y1)));
    if (width < 10 || height < 10) return;

    const pixels = editorContext.getImageData(x, y, width, height);
    editorCanvas.width = width;
    editorCanvas.height = height;
    editorContext.putImageData(pixels, 0, 0);
    imageEditorState.selection = null;
    updateCropSelection();
    saveEditorHistory();
  }

  async function openImageEditor(file) {
    if (!IMAGE_TYPES.has(file.type)) { toast('Format gambar harus JPG, PNG, WebP, atau GIF'); return; }
    if (file.size < 1 || file.size > MAX_SOURCE_IMAGE_BYTES) { toast('Ukuran file sumber maksimal 20 MB'); return; }

    let bitmap;
    try {
      bitmap = await createImageBitmap(file);
      const scale = Math.min(1, MAX_EDITOR_DIMENSION / Math.max(bitmap.width, bitmap.height));
      editorCanvas.width = Math.max(1, Math.round(bitmap.width * scale));
      editorCanvas.height = Math.max(1, Math.round(bitmap.height * scale));
      editorContext.drawImage(bitmap, 0, 0, editorCanvas.width, editorCanvas.height);
      imageEditorState = { tool: 'pen', dragging: false, history: [], selection: null, start: null };
      saveEditorHistory();
      selectEditorTool('pen');
      imageEditor.classList.remove('hidden');
      document.body.classList.add('editor-open');
      $('#cancelImageEdit').focus();
    } catch (error) {
      closeImageEditor();
      toast('Gambar tidak bisa dibuka untuk diedit');
    } finally {
      bitmap?.close();
    }
  }

  function closeImageEditor() {
    imageEditor.classList.add('hidden');
    document.body.classList.remove('editor-open');
    editorCanvas.width = 0;
    editorCanvas.height = 0;
    editorCropSelection.classList.add('hidden');
    $('#applyImageCrop').classList.add('hidden');
    editorText.value = '';
    imageEditorState = null;
  }

  async function sendEditedImage() {
    if (!imageEditorState || sending) return;
    const button = $('#sendEditedImage');
    button.disabled = true;
    try {
      const blob = await new Promise((resolve) => editorCanvas.toBlob(resolve, OUTPUT_IMAGE_TYPE, 0.92));
      if (!blob) throw new Error('image_export_failed');
      closeImageEditor();
      await sendImage(blob);
    } catch (error) {
      toast('Gagal menyiapkan gambar untuk dikirim');
    } finally {
      button.disabled = false;
    }
  }

  editorCanvas.addEventListener('pointerdown', (event) => {
    if (!imageEditorState) return;
    const point = editorPoint(event);
    if (imageEditorState.tool === 'text') {
      addEditorText(point);
      return;
    }
    event.preventDefault();
    editorCanvas.setPointerCapture(event.pointerId);
    imageEditorState.dragging = true;
    imageEditorState.start = point;
    if (imageEditorState.tool === 'crop') {
      imageEditorState.selection = { x1: point.x, y1: point.y, x2: point.x, y2: point.y };
      updateCropSelection();
      return;
    }
    imageEditorState.lastPoint = point;
    editorContext.beginPath();
    editorContext.moveTo(point.x, point.y);
    editorContext.lineCap = 'round';
    editorContext.lineJoin = 'round';
    editorContext.strokeStyle = $('#editorColor').value;
    editorContext.lineWidth = Number($('#editorSize').value);
    editorContext.lineTo(point.x + 0.1, point.y + 0.1);
    editorContext.stroke();
  });

  editorCanvas.addEventListener('pointermove', (event) => {
    if (!imageEditorState?.dragging) return;
    const point = editorPoint(event);
    if (imageEditorState.tool === 'crop') {
      imageEditorState.selection.x2 = point.x;
      imageEditorState.selection.y2 = point.y;
      updateCropSelection();
      return;
    }
    editorContext.beginPath();
    editorContext.moveTo(imageEditorState.lastPoint.x, imageEditorState.lastPoint.y);
    editorContext.lineTo(point.x, point.y);
    editorContext.lineCap = 'round';
    editorContext.lineJoin = 'round';
    editorContext.strokeStyle = $('#editorColor').value;
    editorContext.lineWidth = Number($('#editorSize').value);
    editorContext.stroke();
    imageEditorState.lastPoint = point;
  });

  function finishEditorPointer() {
    if (!imageEditorState?.dragging) return;
    const wasDrawing = imageEditorState.tool === 'pen';
    imageEditorState.dragging = false;
    if (wasDrawing) saveEditorHistory();
  }
  editorCanvas.addEventListener('pointerup', finishEditorPointer);
  editorCanvas.addEventListener('pointercancel', finishEditorPointer);
  document.querySelectorAll('.editor-tool').forEach((button) => {
    button.addEventListener('click', () => selectEditorTool(button.dataset.tool));
  });
  undoImageEdit.onclick = () => {
    if (!imageEditorState || imageEditorState.history.length <= 1) return;
    imageEditorState.history.pop();
    const previous = imageEditorState.history[imageEditorState.history.length - 1];
    editorCanvas.width = previous.width;
    editorCanvas.height = previous.height;
    editorContext.putImageData(previous.pixels, 0, 0);
    imageEditorState.selection = null;
    updateCropSelection();
    undoImageEdit.disabled = imageEditorState.history.length <= 1;
  };
  $('#rotateImageEdit').onclick = () => {
    if (!imageEditorState) return;
    const rotated = document.createElement('canvas');
    rotated.width = editorCanvas.height;
    rotated.height = editorCanvas.width;
    const context = rotated.getContext('2d');
    context.translate(rotated.width, 0);
    context.rotate(Math.PI / 2);
    context.drawImage(editorCanvas, 0, 0);
    editorCanvas.width = rotated.width;
    editorCanvas.height = rotated.height;
    editorContext.drawImage(rotated, 0, 0);
    imageEditorState.selection = null;
    updateCropSelection();
    saveEditorHistory();
  };
  $('#applyImageCrop').onclick = applyEditorCrop;
  $('#cancelImageEdit').onclick = closeImageEditor;
  $('#sendEditedImage').onclick = sendEditedImage;

  // ---------- kirim ----------
  let sending = false;

  async function sendWithRetry(text, from) {
    return sendPayloadWithRetry(text, from);
  }

  async function send() {
    const text = textInput.value.trim();
    if (!text || !state.topic || sending) return;
    const from = nameInput.value.trim() || 'Anonim';
    sending = true;
    $('#sendBtn').disabled = true;
    $('#attachBtn').disabled = true;
    try {
      const { partCount } = await sendWithRetry(text, from);
      textInput.value = '';
      autosize();
      updateCounter();
      if (partCount > 1) toast(`Terkirim dalam ${partCount} potongan`);
    } catch (e) {
      toast(e.message === 'over'
        ? 'Terlalu panjang untuk relay — coba kurangi teks atau perpendek nama.'
        : 'Gagal kirim, cek koneksi');
    } finally {
      sending = false;
      $('#sendBtn').disabled = false;
      $('#attachBtn').disabled = false;
    }
  }

  async function sendImage(file) {
    if (!state.topic || sending) return;
    if (!IMAGE_TYPES.has(file.type)) { toast('Format gambar harus JPG, PNG, WebP, atau GIF'); return; }
    if (file.size < 1 || file.size > MAX_SOURCE_IMAGE_BYTES) { toast('Ukuran file sumber maksimal 20 MB'); return; }

    const from = nameInput.value.trim() || 'Anonim';
    sending = true;
    $('#sendBtn').disabled = true;
    $('#attachBtn').disabled = true;
    try {
      const compressed = await compressImage(file);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const encrypted = new Uint8Array(await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv }, state.key, await compressed.arrayBuffer()
      ));
      const bytes = new Uint8Array(iv.length + encrypted.length);
      bytes.set(iv);
      bytes.set(encrypted, iv.length);
      const image = { type: OUTPUT_IMAGE_TYPE, size: compressed.size };
      const { partCount } = await sendPayloadWithRetry(b64(bytes), from, { image });
      toast(partCount > 1 ? `Gambar kecil terkirim (${partCount} potongan)` : 'Gambar kecil terkirim');
    } catch (error) {
      const message = {
        image_compression_failed: 'Gambar tidak bisa dikompres cukup kecil; coba gambar lain',
        webp_not_supported: 'Browser ini tidak mendukung kompresi WebP',
        over: 'Relay menolak pesan gambar'
      }[error.message] || 'Gagal kirim gambar, cek koneksi';
      toast(message);
    } finally {
      sending = false;
      $('#sendBtn').disabled = false;
      $('#attachBtn').disabled = false;
    }
  }

  function autosize() {
    textInput.style.height = 'auto';
    textInput.style.height = Math.min(textInput.scrollHeight, 260) + 'px';
  }

  // penghitung karakter realtime (muncul saat melewati ambang bawah)
  const counterEl = $('#charCount');
  function updateCounter() {
    const n = textInput.value.trim().length;
    if (n < SOFT_WARN_CHARS) { counterEl.textContent = ''; return; }
    counterEl.textContent = `${n.toLocaleString('id-ID')} karakter`;
  }

  // ---------- event ----------
  $('#newBtn').onclick = () => joinRoom(randomCode());
  $('#joinForm').onsubmit = (e) => { e.preventDefault(); joinRoom(codeInput.value); };
  $('#leaveBtn').onclick = () => leaveRoom(false);
  $('#copyLink').onclick = () => {
    const url = location.origin + location.pathname + '#' + encodeURIComponent(state.code);
    navigator.clipboard.writeText(url).then(() => toast('Link room tersalin'));
  };
  $('#sendForm').onsubmit = (e) => { e.preventDefault(); send(); };
  $('#attachBtn').onclick = () => $('#imageInput').click();
  $('#imageInput').addEventListener('change', (e) => {
    const file = e.target.files[0];
    e.target.value = '';
    if (file) openImageEditor(file);
  });
  imageViewerClose.onclick = closeImageViewer;
  $('#editViewedImage').onclick = editViewedImage;
  imageViewerZoom.onclick = () => {
    const zoomed = imageViewerImage.classList.toggle('zoomed');
    imageViewerZoom.textContent = zoomed ? 'Kecilkan' : 'Perbesar';
  };
  imageViewerImage.onclick = imageViewerZoom.onclick;
  imageViewer.onclick = (e) => {
    if (e.target === imageViewer) closeImageViewer();
  };
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !imageEditor.classList.contains('hidden')) {
      closeImageEditor();
      return;
    }
    if (e.key === 'Escape' && !imageViewer.classList.contains('hidden')) closeImageViewer();
  });
  textInput.addEventListener('input', () => { autosize(); updateCounter(); });
  textInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); }
  });

  // Auto-join dari link (#kode)
  if (location.hash.length > 1) joinRoom(decodeURIComponent(location.hash.slice(1)));
})();
