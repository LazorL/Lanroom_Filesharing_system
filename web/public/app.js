(function () {
  "use strict";

  const vault = window.LanRoomVault;
  const OLD_KEYS = ["lanroom_paired_v1", "lanroom_rooms_v2"];
  const PLAIN_CHUNK_SIZE = 4 * 1024 * 1024; // 4 MB plaintext per chunk
  const AUTH_TAG_SIZE = 16;
  const ENC_CHUNK_SIZE = PLAIN_CHUNK_SIZE + AUTH_TAG_SIZE;
  const CONCURRENT_UPLOADS = 4;

  const C = window.LanRoomCrypto;

  const state = {
    hubInfo: null,
    sessionJWT: "",
    sessionMACKey: "",
    roomKeyBytes: null, // 32-byte Uint8Array derived locally; never leaves client
    room: null,
    quota: null,
    deviceID: "",
    deviceName: "",
    isOwner: false,
    items: [],
    previewURLs: [],
    ws: null,
    wsReconnectTimer: null,
    intentionalExit: false
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const t = $("toast");
    const host = [...document.querySelectorAll("dialog[open]")].at(-1) || document.body;
    if (t.parentElement !== host) host.appendChild(t);
    t.textContent = msg;
    t.classList.add("visible");
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => t.classList.remove("visible"), 4000);
  }

  function formatBytes(bytes) {
    if (!bytes || bytes <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    return (bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 2) + " " + units[i];
  }

  function formatRemainingTime(expiresAtMs) {
    if (!expiresAtMs) return "最多保留 7 天";
    const diffMs = expiresAtMs - Date.now();
    if (diffMs <= 0) return "已到期";
    const totalHours = Math.floor(diffMs / 3600000);
    const days = Math.floor(totalHours / 24);
    const hours = totalHours % 24;
    if (days > 0) return `剩余 ${days} 天 ${hours} 小时`;
    const mins = Math.max(1, Math.floor((diffMs % 3600000) / 60000));
    return hours > 0 ? `剩余 ${hours} 小时 ${mins} 分钟` : `剩余 ${mins} 分钟`;
  }

  function detectDeviceInfo() {
    const ua = navigator.userAgent || "";
    if (/iPad/i.test(ua)) return { platform: "ios", name: "iPad Safari" };
    if (/iPhone/i.test(ua)) return { platform: "ios", name: "iPhone Safari" };
    if (/Android/i.test(ua)) return { platform: "android", name: "Android Browser" };
    if (/Macintosh|Mac OS X/i.test(ua)) return { platform: "macos", name: "Mac Browser" };
    if (/Windows/i.test(ua)) return { platform: "windows", name: "Windows PC" };
    return { platform: "web", name: "Web Client" };
  }

  // ---------------- Local Multi-Room E2EE Vault ----------------
  function cleanLegacyKeys() {
    for (const k of OLD_KEYS) {
      try { localStorage.removeItem(k); } catch (_) {}
    }
  }

  // ---------------- Anti-Hijack Signed HTTP Client ----------------
  function buildSignedHeaders(method, pathWithQuery, token, macKey, extraHeaders, body) {
    const headers = Object.assign({}, extraHeaders || {});
    if (token && macKey) {
      const urlObj = new URL(pathWithQuery, window.location.origin);
      const tsStr = String(Date.now());
      const nonce = C.bytesToHex(C.randomBytes(12));
      const digest = C.bytesToHex(C.sha256Bytes(typeof body === "string" ? C.utf8Bytes(body) : body || new Uint8Array()));
      headers["X-LanRoom-Content-SHA256"] = digest;
      const payload = `lanroom-request-v2\n${method.toUpperCase()}\n${urlObj.pathname}${urlObj.search}\n${tsStr}\n${nonce}\n${digest}`;
      const sig = C.hmacSha256Hex(payload, macKey);
      headers["Authorization"] = "Bearer " + token;
      headers["X-LanRoom-Ts"] = tsStr;
      headers["X-LanRoom-Nonce"] = nonce;
      headers["X-LanRoom-Sig"] = sig;
    }
    return headers;
  }

  async function apiFetch(path, opts = {}) {
    const method = (opts.method || "GET").toUpperCase();
    const token = opts._overrideJWT || state.sessionJWT;
    const macKey = opts._overrideMACKey || state.sessionMACKey;
    const headers = buildSignedHeaders(method, path, token, macKey, opts.headers, opts.body);

    const resp = await fetch(path, Object.assign({}, opts, { method, headers }));
    if (!resp.ok) {
      let errMsg = `HTTP ${resp.status}`;
      let destroyed = false;
      try {
        const j = await resp.json();
        if (j && j.error) errMsg = j.error;
        if (j && j.room_destroyed) destroyed = true;
      } catch (_) {}
      const err = new Error(errMsg);
      err.status = resp.status;
      err.roomDestroyed = destroyed;
      throw err;
    }
    return resp.json();
  }

  // ---------------- X25519 Encrypted Handshakes (Join & Reconnect) ----------------
  async function performEncryptedJoin(roomID, password, deviceName, platform) {
    if (!state.hubInfo || !state.hubInfo.server_public_key) {
      state.hubInfo = await apiFetch("/api/info");
    }
    const authToken = C.deriveAuthToken(roomID, password);
    const ch = C.createEphemeralEnvelopeChannel(state.hubInfo.server_public_key);
    const reqEnv = C.sealEnvelope(ch.envKey, ch.clientPublicKeyHex, "lanroom-join-req", {
      room_id: roomID,
      auth_token: authToken,
      device_name: deviceName,
      platform: platform
    });

    const respEnv = await apiFetch("/api/auth/join", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(reqEnv)
    });

    const authData = C.openEnvelope(ch.envKey, respEnv, "lanroom-join-resp");
    const roomKeyBytes = C.deriveRoomMasterKey(password, authData.room.e2ee_salt);
    return { authData, roomKeyHex: C.bytesToHex(roomKeyBytes) };
  }

  async function obtainSessionForSavedRoom(saved) {
    const chRes = await apiFetch(`/api/auth/challenge?device_id=${encodeURIComponent(saved.device_id)}`);
    if (saved.server_id && chRes.server_id && saved.server_id !== chRes.server_id) {
      throw new Error("Hub 节点身份已变更，请重新输入口令验证");
    }
    const sig = C.hmacSha256Hex(chRes.challenge, saved.device_secret);
    const ch = C.createEphemeralEnvelopeChannel(chRes.server_public_key || state.hubInfo.server_public_key);
    const reqEnv = C.sealEnvelope(ch.envKey, ch.clientPublicKeyHex, "lanroom-reconnect-req", {
      device_id: saved.device_id,
      challenge: chRes.challenge,
      signature: sig
    });

    const respEnv = await apiFetch("/api/auth/reconnect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(reqEnv)
    });
    return C.openEnvelope(ch.envKey, respEnv, "lanroom-reconnect-resp");
  }

  // ---------------- Lobby: Verify & Render Owner / Partner Room Lists ----------------
  async function syncAndRenderRoomLists() {
    const map = await vault.list();
    const entries = [...map.values()];
    if (!entries.length) {
      renderLobbyLists([], []);
      return;
    }

    try {
      const queries = entries.map((e) => ({ room_id: e.room_id, device_id: e.device_id }));
      const statuses = [];
      for (let i=0; i<queries.length; i+=100) {
        const data = await apiFetch("/api/rooms/status", {
          method:"POST", headers:{"Content-Type":"application/json"},
          body: JSON.stringify({ memberships:queries.slice(i,i+100) })
        });
        statuses.push(...data.rooms);
      }
      const ownerList = [];
      const partnerList = [];

      for (const st of statuses) {
        if (!st.exists) {
          await vault.remove(st.room_id,st.device_id);
          continue;
        }
        const saved = map.get(st.room_id);
        if (!saved) continue;

        saved.display_name = st.display_name || st.room_id;
        saved.is_owner = !!st.is_owner;

        const merged = Object.assign({}, saved, st);
        if (st.is_owner) ownerList.push(merged);
        else partnerList.push(merged);
      }

      ownerList.sort((a, b) => (b.created_at || 0) - (a.created_at || 0));
      partnerList.sort((a, b) => (b.created_at || 0) - (a.created_at || 0));
      renderLobbyLists(ownerList, partnerList);
    } catch (err) {
      for (const id of ["owner-rooms-list","partner-rooms-list"]) {
        const empty = $(id).querySelector(".empty-hint");
        if (empty) empty.textContent = "暂时无法读取，请刷新列表重试。";
      }
      showToast("同步房间列表失败: " + err.message);
    }
  }

  function renderLobbyLists(ownerRooms, partnerRooms) {
    const ownerBox = $("owner-rooms-list");
    const partnerBox = $("partner-rooms-list");
    $("owner-count").textContent = ownerRooms.length;
    $("partner-count").textContent = partnerRooms.length;

    if (!ownerRooms.length) {
      ownerBox.innerHTML = `<div class="empty-hint">创建房间后，可以从这里再次进入。</div>`;
    } else {
      ownerBox.innerHTML = "";
      for (const r of ownerRooms) ownerBox.appendChild(buildSavedRoomCard(r, true));
    }

    if (!partnerRooms.length) {
      partnerBox.innerHTML = `<div class="empty-hint">加入他人的房间后，会在这里留下记录。</div>`;
    } else {
      partnerBox.innerHTML = "";
      for (const r of partnerRooms) partnerBox.appendChild(buildSavedRoomCard(r, false));
    }
  }

  function buildSavedRoomCard(r, isOwner) {
    const card = document.createElement("div");
    card.className = "saved-room-card";
    card.innerHTML = `
      <div>
        <div class="saved-room-title">${escapeHTML(r.display_name || r.room_id)}</div>
        ${r.display_name && r.display_name !== r.room_id ? `<div class="saved-room-meta">ID · ${escapeHTML(r.room_id)}</div>` : ""}
        <div class="saved-room-meta">
          ${Number(r.item_count) || 0} 个加密条目 · 已用 ${formatBytes(r.used_bytes || 0)} · ${Number(r.online_count) || 0} 台在线 · ${formatRemainingTime(r.expires_at)}
        </div>
      </div>
      <div class="saved-room-actions"></div>
    `;

    const act = card.querySelector(".saved-room-actions");
    act.appendChild(makeBtn(window.isSecureContext ? "进入房间" : "解锁并进入", "btn btn-sm btn-primary", () => reconnectIntoSavedRoom(r.room_id)));

    if (isOwner) {
      act.appendChild(makeBtn("销毁房间", "btn btn-sm btn-danger", () => destroySavedRoomFromLobby(r.room_id)));
    } else {
      act.appendChild(makeBtn("移除记录", "btn btn-sm btn-outline", () => removePartnerRoomFromLobby(r.room_id)));
    }
    return card;
  }

  async function savedRoomForAction(roomID) {
    try { return await vault.get(roomID); }
    catch (err) {
      $("room-id-input").value = roomID;
      $("room-pass-input").focus();
      $("auth-error").textContent = err.message;
      return null;
    }
  }

  async function reconnectIntoSavedRoom(roomID) {
    const saved = await savedRoomForAction(roomID);
    if (!saved) return;

    try {
      const recRes = await obtainSessionForSavedRoom(saved);
      enterRoomSession(recRes, saved.room_key_hex);
      showToast(`已通过加密握手进入房间 "${recRes.room.display_name}"`);
    } catch (err) {
      if (err.status === 404 || err.status === 403 || err.roomDestroyed) {
        await vault.remove(roomID,saved.device_id);
        await syncAndRenderRoomLists();
        showToast("该房间已销毁或凭证已失效，已自动清理本地信息");
      } else {
        showToast("免密进入失败: " + err.message);
      }
    }
  }

  async function destroySavedRoomFromLobby(roomID) {
    const saved = await savedRoomForAction(roomID);
    if (!saved) return;
    if (!await confirmAction("销毁房间？",`房间 #${roomID} 的所有共享内容都将永久删除。`,"销毁房间")) return;
    {
      try {
        const recRes = await obtainSessionForSavedRoom(saved);
        await apiFetch(`/api/rooms/${encodeURIComponent(roomID)}`, {
          method: "DELETE",
          _overrideJWT: recRes.session_jwt,
          _overrideMACKey: recRes.session_mac_key
        });
      } catch (err) { if (err.status !== 404 && err.status !== 403) { showToast(err.message); return; } }
    }
    await vault.remove(roomID,saved.device_id);
    await syncAndRenderRoomLists();
    showToast(`房间 #${roomID} 及本地密钥已彻底销毁`);
  }

  async function removePartnerRoomFromLobby(roomID) {
    const saved = await savedRoomForAction(roomID);
    if (!saved) return;
    if (!await confirmAction("移除房间记录？",`将清除本机保存的 #${roomID} 凭证。`,"移除记录")) return;
    {
      try {
        const recRes = await obtainSessionForSavedRoom(saved);
        await apiFetch(`/api/rooms/${encodeURIComponent(roomID)}/leave`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ keep: false }),
          _overrideJWT: recRes.session_jwt,
          _overrideMACKey: recRes.session_mac_key
        });
      } catch (err) { if (err.status !== 404 && err.status !== 403) { showToast(err.message); return; } }
    }
    await vault.remove(roomID,saved.device_id);
    await syncAndRenderRoomLists();
    showToast(`已清除房间 #${roomID} 的本地加入记录`);
  }

  // ---------------- Active Room Session ----------------
  function enterRoomSession(authData, roomKeyHex) {
    state.sessionJWT = authData.session_jwt;
    state.sessionMACKey = authData.session_mac_key;
    state.roomKeyBytes = C.hexToBytes(roomKeyHex);
    state.room = authData.room;
    state.deviceID = authData.device_id;
    state.deviceName = authData.device_name || "This Device";
    state.isOwner = !!authData.is_owner;
    state.intentionalExit = false;

    $("auth-view").classList.add("hidden");
    $("room-view").classList.remove("hidden");
    const { display_name, room_id } = state.room;
    $("room-title").textContent = display_name && display_name !== room_id ? `${display_name} (#${room_id})` : room_id;
    $("role-badge").textContent = state.isOwner ? "房主" : "成员";
    $("role-badge").className = "badge " + (state.isOwner ? "badge-owner" : "badge-partner");
    $("room-expiry-text").textContent = `房间保留期: ${formatRemainingTime(state.room.expires_at)}`;

    if (state.isOwner) $("destroy-room-btn").classList.remove("hidden");
    else $("destroy-room-btn").classList.add("hidden");

    $("room-title").focus();
    refreshTimeline();
    connectWebSocket();
  }

  function revokePreviewURLs() {
    for (const u of state.previewURLs) {
      try { URL.revokeObjectURL(u); } catch (_) {}
    }
    state.previewURLs = [];
  }

  function exitToLobby() {
    state.intentionalExit = true;
    clearTimeout(state.wsReconnectTimer);
    if (state.ws) {
      try { state.ws.close(); } catch (_) {}
      state.ws = null;
    }
    revokePreviewURLs();
    state.sessionJWT = "";
    state.sessionMACKey = "";
    state.roomKeyBytes = null;
    state.room = null;
    state.items = [];

    $("action-modal").close();
    $("leave-modal").close();
    $("destroy-modal").close();
    $("qr-modal").close();
    $("devices-modal").close();
    $("room-view").classList.add("hidden");
    $("auth-view").classList.remove("hidden");
    $("lobby-title").focus();
    $("timeline-list").replaceChildren();
    $("upload-queue").replaceChildren();
    $("text-share-input").value = "";

    syncAndRenderRoomLists();
  }

  async function refreshTimeline() {
    if (!state.room) return;
    try {
      const data = await apiFetch(`/api/rooms/${encodeURIComponent(state.room.room_id)}/items?limit=100`);
      state.items = data.items || [];
      if (data.room) {
        state.room = data.room;
        $("room-expiry-text").textContent = `房间保留期: ${formatRemainingTime(state.room.expires_at)}`;
      }
      if (data.quota) updateQuotaUI(data.quota);
      renderTimeline();
    } catch (err) {
      if (err.status === 404 || err.roomDestroyed) {
        handleRoomDestroyedCleanup();
        return;
      }
      showToast("拉取时间线失败: " + err.message);
    }
  }

  function updateQuotaUI(quota) {
    state.quota = quota;
    const pct = quota.quota_bytes > 0 ? Math.min(100, (quota.used_bytes / quota.quota_bytes) * 100) : 0;
    $("quota-text").textContent = `加密存储: ${formatBytes(quota.used_bytes)} / ${formatBytes(quota.quota_bytes)} (${quota.item_count || 0} 项)`;
    $("quota-fill").style.transform = `scaleX(${pct / 100})`;
  }

  function connectWebSocket() {
    if (state.ws) {
      try { state.ws.close(); } catch (_) {}
    }
    clearTimeout(state.wsReconnectTimer);
    if (!state.room || !state.sessionJWT || !state.sessionMACKey) return;

    const wsPath = `/api/rooms/${encodeURIComponent(state.room.room_id)}/ws`;
    const tsStr = String(Date.now());
    const nonce = C.bytesToHex(C.randomBytes(12));
    const sig = C.hmacSha256Hex(`lanroom-request-v2\nGET\n${wsPath}\n${tsStr}\n${nonce}\n${C.bytesToHex(C.sha256Bytes(new Uint8Array()))}`, state.sessionMACKey);

    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsURL = `${proto}//${window.location.host}${wsPath}?token=${encodeURIComponent(state.sessionJWT)}&ts=${tsStr}&nonce=${nonce}&sig=${sig}`;
    const ws = new WebSocket(wsURL);
    state.ws = ws;

    ws.onopen = () => {
      $("ws-dot").classList.add("online");
      $("ws-status-label").textContent = "实时同步中";
    };

    ws.onmessage = (ev) => {
      if (ws !== state.ws) return;
      try {
        handleWSEvent(JSON.parse(ev.data)).catch(err => showToast(err.message));
      } catch (_) {}
    };

    ws.onclose = () => {
      if (ws !== state.ws) return;
      $("ws-dot").classList.remove("online");
      $("ws-status-label").textContent = "连接已断开，重连中...";
      if (!state.intentionalExit && state.room) {
        const currentRoomID = state.room.room_id;
        state.wsReconnectTimer = setTimeout(async () => {
          if (state.intentionalExit || !state.room) return;
          try {
            const saved = await vault.get(currentRoomID);
            if (!saved) return;
            const recRes = await obtainSessionForSavedRoom(saved);
            state.sessionJWT = recRes.session_jwt;
            state.sessionMACKey = recRes.session_mac_key;
            connectWebSocket();
          } catch (err) {
            if (err.status === 404 || err.status === 403 || err.roomDestroyed) {
              handleRoomDestroyedCleanup();
            }
          }
        }, 2500);
      }
    };
  }

  async function handleRoomDestroyedCleanup() {
    const rID = state.room && state.room.room_id;
    if (rID) await vault.remove(rID,state.deviceID);
    exitToLobby();
    showToast("该房间已被销毁，相关密钥与记录已自动清除");
  }

  async function handleWSEvent(msg) {
    switch (msg.type) {
      case "item_added": {
        const it = msg.payload;
        if (!state.items.some((x) => x.item_id === it.item_id)) {
          state.items.unshift(it);
          renderTimeline();
        }
        break;
      }
      case "item_updated": {
        const it = msg.payload;
        const idx = state.items.findIndex((x) => x.item_id === it.item_id);
        if (idx >= 0) {
          state.items[idx] = it;
          renderTimeline();
        }
        break;
      }
      case "item_deleted": {
        const id = msg.payload && msg.payload.item_id;
        state.items = state.items.filter((x) => x.item_id !== id);
        renderTimeline();
        break;
      }
      case "room_quota":
        updateQuotaUI(msg.payload);
        break;
      case "room_destroyed":
        handleRoomDestroyedCleanup();
        break;
      case "revoked": {
        const rID = state.room && state.room.room_id;
        if (rID) await vault.remove(rID,state.deviceID);
        exitToLobby();
        showToast("当前设备在该房间的凭证已失效或被移除");
        break;
      }
    }
  }

  // ---------------- E2EE Text & Metadata Helpers ----------------
  function encryptTextItem(plainText) {
    const nonce = C.randomBytes(12);
    const aad = C.utf8Bytes("lanroom-text-v1:" + state.room.room_id);
    const ct = C.sealChaCha20Poly1305(state.roomKeyBytes, nonce, C.utf8Bytes(plainText), aad);
    return {
      textContent: C.bytesToBase64(ct),
      encMeta: JSON.stringify({
        v: 1,
        alg: "chacha20-poly1305",
        kind: "text",
        nonce: C.bytesToHex(nonce)
      })
    };
  }

  function decryptTextItem(item) {
    if (!item.enc_meta) throw new Error("缺少加密信息");
    try {
      const meta = JSON.parse(item.enc_meta);
      if (meta.v !== 1 || meta.kind !== "text" || meta.alg !== "chacha20-poly1305" || !/^[a-f0-9]{24}$/i.test(meta.nonce)) throw new Error("无效的文本加密信息");
      const nonce = C.hexToBytes(meta.nonce);
      const ct = C.base64ToBytes(item.text_content);
      const aad = C.utf8Bytes("lanroom-text-v1:" + item.room_id);
      const plain = C.openChaCha20Poly1305(state.roomKeyBytes, nonce, ct, aad);
      return C.utf8Decode(plain);
    } catch (_) {
      throw new Error("解密验证失败");
    }
  }

  function unwrapFileMeta(item) {
    try {
      const outer = JSON.parse(item.enc_meta);
      if (outer.v !== 1 || outer.kind !== "file" || outer.alg !== "chacha20-poly1305" ||
          outer.plain_chunk_size !== PLAIN_CHUNK_SIZE || outer.enc_chunk_size !== ENC_CHUNK_SIZE ||
          !/^[a-f0-9]{16}$/i.test(outer.base_nonce) || !/^[a-f0-9]{24}$/i.test(outer.meta_nonce)) throw new Error("无效的文件加密信息");
      const metaNonce = C.hexToBytes(outer.meta_nonce);
      const wrapped = C.base64ToBytes(outer.wrapped_meta);
      const aad = C.utf8Bytes("lanroom-filemeta-v1:" + item.room_id);
      const innerBytes = C.openChaCha20Poly1305(state.roomKeyBytes, metaNonce, wrapped, aad);
      const inner = JSON.parse(C.utf8Decode(innerBytes));
      if (!/^[a-f0-9]{64}$/i.test(inner.file_key) || !Number.isSafeInteger(inner.orig_size) || inner.orig_size < 0 ||
          inner.orig_size + Math.ceil(inner.orig_size / PLAIN_CHUNK_SIZE) * AUTH_TAG_SIZE !== item.size_bytes) throw new Error("无效的文件长度或密钥");
      return {
        encrypted: true,
        outer,
        fileKey: C.hexToBytes(inner.file_key),
        baseNonce8: C.hexToBytes(outer.base_nonce),
        encChunkSize: outer.enc_chunk_size || ENC_CHUNK_SIZE,
        filename: inner.filename || "unnamed",
        mimeType: inner.mime_type || "application/octet-stream",
        origSize: inner.orig_size
      };
    } catch (_) {
      return {
        encrypted: true,
        decryptError: true,
        filename: "[密文文件 — 密钥无法解开]",
        mimeType: "application/octet-stream",
        origSize: item.size_bytes
      };
    }
  }

  // ---------------- Leave Modal & Destroy Room Actions ----------------
  function openDialog(id) {
    const dialog = $(id);
    if (!dialog.open) dialog.showModal();
  }

  function confirmAction(title, message, action) {
    const dialog = $("action-modal");
    if (dialog.open) return Promise.resolve(false);
    $("action-title").textContent = title;
    $("action-desc").textContent = message;
    $("action-confirm").textContent = action;
    dialog.returnValue = "";
    dialog.showModal();
    return new Promise(resolve => dialog.addEventListener("close",
      () => resolve(dialog.returnValue === "confirm"), {once: true}));
  }

  function openLeaveModal() {
    if (!state.room) return;
    if (state.isOwner) {
      $("leave-modal-desc").textContent =
        `房间 #${state.room.room_id} 最多保留 7 天。销毁会永久删除所有成员共享的内容。直接关闭页面会保留房间。`;
      $("leave-keep-btn").textContent = "保留房间并离开";
      $("leave-delete-btn").textContent = "销毁房间并离开";
    } else {
      $("leave-modal-desc").textContent =
        `保留记录可以再次进入 #${state.room.room_id}。移除记录会清除本机保存的凭证，其他成员仍可使用房间。`;
      $("leave-keep-btn").textContent = "保留记录并离开";
      $("leave-delete-btn").textContent = "移除本机记录并离开";
    }
    openDialog("leave-modal");
  }

  async function handleLeaveChoice(keep) {
    if (!state.room) return;
    const roomID = state.room.room_id;
    try {
      const res = await apiFetch(`/api/rooms/${encodeURIComponent(roomID)}/leave`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ keep })
      });
      if (!keep || res.destroyed || res.left_partner) {
        await vault.remove(roomID,state.deviceID);
        exitToLobby();
        showToast(res.destroyed ? `房间 #${roomID} 已删除` : `已退出并清除房间 #${roomID} 记录`);
        return;
      }
      exitToLobby();
      showToast(`房间 #${roomID} 已保留（最长 7 天内可免密重进）`);
    } catch (_) {
      showToast("离开操作尚未确认，请检查连接后重试");
    }
  }

  async function handleConfirmDestroyCurrentRoom() {
    if (!state.room) return;
    const roomID = state.room.room_id;
    try {
      await apiFetch(`/api/rooms/${encodeURIComponent(roomID)}`, { method: "DELETE" });
    } catch (err) { if (err.status !== 404) { showToast(err.message); return; } }
    await vault.remove(roomID,state.deviceID);
    exitToLobby();
    showToast(`房间 #${roomID} 已彻底销毁`);
  }

  // ---------------- Timeline & E2EE Streaming Download/Preview ----------------
  function renderTimeline() {
    const list = $("timeline-list");
    const active = document.activeElement;
    const activeGroup = active.closest(".item-actions");
    const focusIndex = activeGroup ? [...activeGroup.children].indexOf(active) : -1;
    const activeID = activeGroup?.id;
    if (!state.items.length) {
      list.innerHTML = `<p class="empty-hint">这里还没有共享记录。发送文本或选择文件后，房间成员就能看到。</p>`;
      if (activeID) $("feed-heading").focus({preventScroll:true});
      return;
    }

    list.innerHTML = "";
    for (const it of state.items) {
      const card = document.createElement("div");
      card.className = "item-card" + (it.pinned ? " pinned" : "");
      const ts = new Date(it.created_at).toLocaleString(document.documentElement.lang);
      const sender = it.device_name || it.device_id.slice(0, 8);
      const canDelete = state.isOwner || it.device_id === state.deviceID;

      let typeLabel = it.item_type === "text" ? "文本" : "文件";
      let fileInfo = null;
      let decodedText = "";
      let verified = true;

      if (it.item_type === "text") {
        try { decodedText = decryptTextItem(it); } catch (err) { verified = false; decodedText = err.message; }
      } else {
        fileInfo = unwrapFileMeta(it);
        verified = !fileInfo.decryptError;
        if (fileInfo.mimeType.startsWith("image/")) typeLabel = "图片";
      }

      let headerBadges = `<span class="badge">${verified ? "" : "未验证 · "}${escapeHTML(typeLabel)}</span>`;
      if (it.pinned) headerBadges += ` <span class="badge badge-pin">已置顶</span>`;

      let bodyHTML = "";
      if (it.item_type === "text") {
        bodyHTML = `<div class="text-body">${escapeHTML(decodedText)}</div>`;
      } else {
        const b3Short = it.blake3_hash ? `密文 BLAKE3: ${escapeHTML(it.blake3_hash.slice(0, 10))}…` : "";
        bodyHTML = `
          <div class="file-body">
            <div>
              <div class="file-name">${escapeHTML(fileInfo.filename)}</div>
              <div class="file-meta">${formatBytes(fileInfo.origSize)} · ${escapeHTML(fileInfo.mimeType)} · ${b3Short}</div>
            </div>
          </div>
          <div id="dl-status-${escapeAttr(it.item_id)}" class="subtitle hidden" style="margin-bottom:6px;"></div>
          <div id="preview-${escapeAttr(it.item_id)}" class="preview-box hidden"></div>
        `;
      }

      card.innerHTML = `
        <div class="item-header">
          <div>${headerBadges} · 来自 <strong>${escapeHTML(sender)}</strong></div>
          <div>${escapeHTML(ts)}</div>
        </div>
        ${bodyHTML}
        <div class="item-actions" id="actions-${escapeAttr(it.item_id)}"></div>
      `;

      const act = card.querySelector(`#actions-${CSS.escape(escapeAttr(it.item_id))}`);
      if (it.item_type === "text" && verified) {
        act.appendChild(makeBtn("复制文本", "btn btn-sm btn-primary", async () => {
          await copyTextSafe(decodedText);
          showToast("已复制到剪贴板");
        }));
      } else if (fileInfo && !fileInfo.decryptError) {
        act.appendChild(makeBtn("解密下载", "btn btn-sm btn-primary", () => downloadAndDecryptFile(it, fileInfo)));
        if (isPreviewable(fileInfo.mimeType)) {
          act.appendChild(makeBtn("解密预览 / 播放", "btn btn-sm btn-outline", () => toggleDecryptedPreview(it, fileInfo)));
        }
      }

      act.appendChild(makeBtn(it.pinned ? "取消置顶" : "置顶免过期", "btn btn-sm btn-outline", async () => {
        try {
          await apiFetch(`/api/items/${encodeURIComponent(it.item_id)}/pin`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ pinned: !it.pinned })
          });
        } catch (e) {
          showToast("操作失败: " + e.message);
        }
      }));

      if (canDelete) {
        act.appendChild(makeBtn("删除", "btn btn-sm btn-danger", async () => {
          if (!await confirmAction("删除共享记录？", "所有成员都将无法再访问这条内容。", "删除记录")) return;
          try {
            await apiFetch(`/api/items/${encodeURIComponent(it.item_id)}`, { method: "DELETE" });
            showToast("已删除");
          } catch (e) {
            showToast("删除失败: " + e.message);
          }
        }));
      }

      list.appendChild(card);
    }
    if (activeID && focusIndex >= 0) {
      const group = document.getElementById(activeID);
      (group?.children[focusIndex] || $("feed-heading")).focus({preventScroll:true});
    }
  }

  function isPreviewable(mime) {
    if (!mime) return false;
    const m = mime.toLowerCase();
    return /^(image\/(png|jpeg|gif|webp|avif|bmp)|video\/(mp4|webm|ogg)|audio\/(mpeg|mp4|ogg|webm|wav|flac))$/.test(m);
  }

  async function fetchDecryptedBlobParts(item, fileInfo, onProgress) {
    const tk = await apiFetch(`/api/items/${encodeURIComponent(item.item_id)}/ticket`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ stream: true })
    });

    if (item.size_bytes === 0 || fileInfo.origSize === 0) {
      return [new Uint8Array(0)];
    }

    const totalEncBytes = item.size_bytes;
    const encChunkSz = fileInfo.encChunkSize;
    const totalChunks = Math.ceil(totalEncBytes / encChunkSz);
    const plainParts = [];

    for (let idx = 0; idx < totalChunks; idx++) {
      const start = idx * encChunkSz;
      const end = Math.min(start + encChunkSz, totalEncBytes) - 1;
      const resp = await fetch(tk.download_url, {
        headers: { Range: `bytes=${start}-${end}` }
      });
      if (resp.status !== 206 || Number(resp.headers.get("Content-Length")) !== end-start+1) {
        throw new Error(`下载分片 ${idx} 失败 (HTTP ${resp.status})`);
      }
      const encBytes = new Uint8Array(await resp.arrayBuffer());
      const plainSlice = C.openChaCha20Poly1305(
        fileInfo.fileKey,
        C.buildChunkNonce(fileInfo.baseNonce8, idx),
        encBytes,
        C.buildChunkAAD(idx)
      );
      plainParts.push(plainSlice);
      if (onProgress) onProgress(idx + 1, totalChunks);
    }
    return plainParts;
  }

  async function downloadAndDecryptFile(item, fileInfo) {
    const statusEl = document.getElementById(`dl-status-${escapeAttr(item.item_id)}`);
    if (statusEl) {
      statusEl.classList.remove("hidden");
      statusEl.textContent = "准备拉取并解密分片...";
    }
    try {
      const parts = await fetchDecryptedBlobParts(item, fileInfo, (done, total) => {
        if (statusEl) statusEl.textContent = `正在分片拉取并 ChaCha20-Poly1305 解密校验 (${done}/${total})...`;
      });
      const blob = new Blob(parts, { type: "application/octet-stream" });
      const objURL = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = objURL;
      a.download = fileInfo.filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(objURL), 15000);
      if (statusEl) {
        statusEl.textContent = "解密校验通过，已触发本地保存";
        setTimeout(() => statusEl.classList.add("hidden"), 2500);
      }
    } catch (err) {
      if (statusEl) statusEl.textContent = "解密下载失败: " + err.message;
      showToast("解密下载失败: " + err.message);
    }
  }

  async function toggleDecryptedPreview(item, fileInfo) {
    const box = document.getElementById(`preview-${escapeAttr(item.item_id)}`);
    const statusEl = document.getElementById(`dl-status-${escapeAttr(item.item_id)}`);
    if (!box) return;
    if (!box.classList.contains("hidden")) {
      box.innerHTML = "";
      box.classList.add("hidden");
      return;
    }

    if (statusEl) {
      statusEl.classList.remove("hidden");
      statusEl.textContent = "正在解密媒体内容...";
    }
    try {
      const parts = await fetchDecryptedBlobParts(item, fileInfo, (done, total) => {
        if (statusEl) statusEl.textContent = `解密媒体分片 (${done}/${total})...`;
      });
      const blob = new Blob(parts, { type: fileInfo.mimeType });
      const objURL = URL.createObjectURL(blob);
      state.previewURLs.push(objURL);

      const mime = fileInfo.mimeType.toLowerCase();
      box.innerHTML = "";
      if (mime.startsWith("image/")) {
        const img = document.createElement("img");
        img.src = objURL;
        img.alt = fileInfo.filename;
        box.appendChild(img);
      } else if (mime.startsWith("video/")) {
        const vid = document.createElement("video");
        vid.controls = true;
        vid.playsInline = true;
        vid.src = objURL;
        box.appendChild(vid);
      } else if (mime.startsWith("audio/")) {
        const aud = document.createElement("audio");
        aud.controls = true;
        aud.src = objURL;
        box.appendChild(aud);
      }
      box.classList.remove("hidden");
      if (statusEl) statusEl.classList.add("hidden");
    } catch (err) {
      if (statusEl) statusEl.textContent = "预览失败: " + err.message;
      showToast("解密预览失败: " + err.message);
    }
  }

  // ---------------- Single-Pass Bounded-Memory E2EE Chunked Upload ----------------
  async function uploadSingleFile(file) {
    const queue = $("upload-queue");
    const row = document.createElement("div");
    row.className = "upload-row";
    row.innerHTML = `
      <div class="upload-row-top">
        <strong>🔒 ${escapeHTML(file.name)} (${formatBytes(file.size)})</strong>
        <span class="up-status">生成文件独立密钥...</span>
      </div>
      <div class="progress-track"><div class="progress-fill up-bar"></div></div>
    `;
    queue.prepend(row);
    const statusEl = row.querySelector(".up-status");
    const barEl = row.querySelector(".up-bar");

    try {
      const fileKey = C.randomBytes(32);
      const baseNonce8 = C.randomBytes(8);
      const metaNonce12 = C.randomBytes(12);

      const innerPlain = C.utf8Bytes(JSON.stringify({
        file_key: C.bytesToHex(fileKey),
        filename: file.name,
        mime_type: file.type || "application/octet-stream",
        orig_size: file.size
      }));
      const wrappedMeta = C.sealChaCha20Poly1305(
        state.roomKeyBytes,
        metaNonce12,
        innerPlain,
        C.utf8Bytes("lanroom-filemeta-v1:" + state.room.room_id)
      );

      const totalChunks = file.size > 0 ? Math.ceil(file.size / PLAIN_CHUNK_SIZE) : 0;
      const encTotalSize = file.size > 0 ? file.size + totalChunks * AUTH_TAG_SIZE : 0;

      const outerMetaStr = JSON.stringify({
        v: 1,
        alg: "chacha20-poly1305",
        kind: "file",
        plain_chunk_size: PLAIN_CHUNK_SIZE,
        enc_chunk_size: ENC_CHUNK_SIZE,
        base_nonce: C.bytesToHex(baseNonce8),
        meta_nonce: C.bytesToHex(metaNonce12),
        wrapped_meta: C.bytesToBase64(wrappedMeta)
      });

      const sess = await apiFetch(`/api/rooms/${encodeURIComponent(state.room.room_id)}/uploads/init`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filename: "encrypted.bin",
          mime_type: "application/octet-stream",
          total_size: encTotalSize,
          chunk_size: ENC_CHUNK_SIZE,
          enc_meta: outerMetaStr
        })
      });

      const b3Hasher = C.createBlake3Hasher();
      let uploadedEncBytes = 0;
      const startTime = performance.now();
      const inFlight = new Set();
      let firstWorkerErr = null;

      for (let idx = 0; idx < totalChunks; idx++) {
        if (firstWorkerErr) throw firstWorkerErr;
        while (inFlight.size >= CONCURRENT_UPLOADS) {
          await Promise.race(inFlight);
        }
        if (firstWorkerErr) throw firstWorkerErr;

        const pStart = idx * PLAIN_CHUNK_SIZE;
        const pEnd = Math.min(pStart + PLAIN_CHUNK_SIZE, file.size);
        const plainSlice = new Uint8Array(await file.slice(pStart, pEnd).arrayBuffer());

        const encChunk = C.sealChaCha20Poly1305(
          fileKey,
          C.buildChunkNonce(baseNonce8, idx),
          plainSlice,
          C.buildChunkAAD(idx)
        );
        b3Hasher.update(encChunk);

        const p = uploadChunkWithRetry(sess.upload_id, idx, encChunk)
          .then(() => {
            uploadedEncBytes += encChunk.length;
            const elapsedSec = Math.max(0.05, (performance.now() - startTime) / 1000);
            const speedMB = (uploadedEncBytes / (1024 * 1024)) / elapsedSec;
            const pct = encTotalSize > 0 ? (uploadedEncBytes / encTotalSize) * 95 : 95;
            barEl.style.transform = `scaleX(${pct / 100})`;
            statusEl.textContent = `加密上传 ${Math.min(100, Math.round((uploadedEncBytes / (encTotalSize || 1)) * 100))}% · ${speedMB.toFixed(1)} MB/s`;
          })
          .catch((e) => {
            firstWorkerErr = e;
          })
          .finally(() => {
            inFlight.delete(p);
          });
        inFlight.add(p);
      }

      await Promise.all(inFlight);
      if (firstWorkerErr) throw firstWorkerErr;

      const cipherBlake3 = b3Hasher.digestHex();
      statusEl.textContent = "服务端校验密文 BLAKE3 并落盘...";
      barEl.style.transform = "scaleX(.98)";

      await apiFetch(`/api/uploads/${encodeURIComponent(sess.upload_id)}/complete`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ expected_blake3: cipherBlake3 })
      });

      barEl.style.transform = "scaleX(1)";
      statusEl.textContent = "端到端加密上传完成";
      showToast(`已上传「${file.name}」`);
      setTimeout(() => row.remove(), 2500);
    } catch (err) {
      statusEl.textContent = "失败: " + err.message;
      showToast(`「${file.name}」上传失败：${err.message}`);
      barEl.style.background = "var(--danger)";
    }
  }

  async function uploadChunkWithRetry(uploadID, idx, encBytes) {
    let lastErr;
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        await apiFetch(`/api/uploads/${encodeURIComponent(uploadID)}/chunks/${idx}`, {
          method: "PUT",
          headers: { "Content-Type": "application/octet-stream" },
          body: encBytes
        });
        return;
      } catch (err) {
        lastErr = err;
        await new Promise((r) => setTimeout(r, 400 * (attempt + 1)));
      }
    }
    throw lastErr;
  }

  // ---------------- Modals (QR & Devices) ----------------
  function openQRModal() {
    const lanURLs = state.hubInfo?.lan_urls || [];
    const loopbackOnly = !lanURLs.length && ["localhost","127.0.0.1","[::1]"].includes(location.hostname);
    $("qr-content").hidden = loopbackOnly;
    $("qr-local-note").hidden = !loopbackOnly;
    if (loopbackOnly) { openDialog("qr-modal"); return; }
    const urls = [...new Set([location.origin, ...lanURLs])];
    if (lanURLs.length && ["localhost","127.0.0.1","[::1]"].includes(location.hostname)) urls.shift();

    const sel = $("qr-url-select");
    sel.innerHTML = "";
    for (const base of urls) {
      const full = `${base}/?room=${encodeURIComponent(state.room.room_id)}`;
      const opt = document.createElement("option");
      opt.value = full;
      opt.textContent = full;
      sel.appendChild(opt);
    }

    const renderSelected = () => {
      const targetURL = sel.value;
      $("qr-svg-box").innerHTML = window.LanRoomQR.renderQRSVG(targetURL, 210);
      $("qr-link-text").textContent = targetURL;
    };
    sel.onchange = renderSelected;
    renderSelected();
    openDialog("qr-modal");
  }

  async function openDevicesModal() {
    openDialog("devices-modal");
    const box = $("devices-list");
    box.innerHTML = `<div class="subtitle">加载中...</div>`;
    try {
      const data = await apiFetch(`/api/rooms/${encodeURIComponent(state.room.room_id)}/devices`);
      const devs = data.devices || [];
      box.innerHTML = "";
      for (const d of devs) {
        const row = document.createElement("div");
        row.className = "device-row";
        const statusTxt = d.revoked ? "已吊销" : (d.online ? "在线" : "离线");
        const selfTag = d.device_id === state.deviceID ? " (本机)" : "";
        const ownerTag = d.is_owner ? " [Owner]" : " [Partner]";
        row.innerHTML = `
          <div>
            <div><strong>${escapeHTML(d.device_name)}${selfTag}${ownerTag}</strong></div>
            <div class="file-meta">${escapeHTML(d.platform)} · ${statusTxt}</div>
          </div>
          <div class="dev-act"></div>
        `;
        if (state.isOwner && !d.revoked && d.device_id !== state.deviceID) {
          row.querySelector(".dev-act").appendChild(
            makeBtn("吊销设备", "btn btn-sm btn-danger", async () => {
              if (!await confirmAction("吊销设备凭证？", `设备「${d.device_name}」将断开连接。`, "吊销凭证")) return;
              await apiFetch(`/api/rooms/${encodeURIComponent(state.room.room_id)}/devices/${encodeURIComponent(d.device_id)}/revoke`, {
                method: "POST"
              });
              showToast(`已吊销设备 ${d.device_name}`);
              openDevicesModal();
            })
          );
        }
        box.appendChild(row);
      }
    } catch (e) {
      box.innerHTML = `<div class="error-msg">${escapeHTML(e.message)}</div>`;
    }
  }

  async function copyTextSafe(text) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const copied = document.execCommand("copy");
    ta.remove();
    if (!copied) throw new Error("复制失败，请选中文本后手动复制");
  }

  function makeBtn(label, cls, onClick) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = cls;
    b.textContent = label;
    b.addEventListener("click", async () => {
      try { await onClick(); } catch (err) { showToast(err.message); }
    });
    return b;
  }

  function escapeHTML(str) {
    return String(str).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[c]));
  }

  function escapeAttr(str) {
    return String(str).replace(/[^a-zA-Z0-9_-]/g, "_");
  }

  // ---------------- Bootstrap ----------------
  async function init() {
    const secure = location.protocol === "https:";
    $("transport-mode").textContent = secure ? "HTTPS" : "HTTP";
    $("transport-mode").parentElement.classList.toggle("secure", secure);
    $("shortcut").textContent = /Mac|iPhone|iPad/.test(navigator.platform) ? "⌘ + Enter 发送" : "Ctrl + Enter 发送";
    $("transport-status").textContent = secure ? "当前连接使用 TLS，内容在设备上加密。" :
      "仅限可信网络。当前连接无法验证 Hub 身份，页面可能被篡改。";
    try { await vault.init(); cleanLegacyKeys(); }
    catch (err) { $("auth-error").textContent = "无法打开本机凭证库：" + err.message; return; }

    if ("serviceWorker" in navigator && window.isSecureContext) {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    }

    const devInfo = detectDeviceInfo();
    $("device-name-input").value = devInfo.name;

    const urlRoom = new URLSearchParams(window.location.search).get("room");
    if (urlRoom) $("room-id-input").value = urlRoom;

    try {
      state.hubInfo = await apiFetch("/api/info");
      await syncAndRenderRoomLists();
    } catch (err) {
      $("auth-error").textContent = "无法连接 Hub /api/info: " + err.message;
    }

    $("refresh-rooms-btn").addEventListener("click", async (event) => {
      const button = event.currentTarget;
      button.disabled = true;
      try { await syncAndRenderRoomLists(); } finally { button.disabled = false; }
    });

    $("join-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("auth-error").textContent = "";
      const btn = $("join-submit-btn");
      btn.disabled = true;
      btn.textContent = "正在验证口令…";
      try {
        const roomID = $("room-id-input").value.trim();
        const password = $("room-pass-input").value;
        const devName = $("device-name-input").value.trim() || devInfo.name;
        let saved = await vault.get(roomID,password);
        let authData,roomKeyHex;
        if (saved) {
          try { authData = await obtainSessionForSavedRoom(saved); }
          catch (err) {
            if (err.status !== 404 && err.status !== 403) throw err;
            await vault.remove(roomID,saved.device_id);
            saved=null;
          }
        }
        if (saved) {
          roomKeyHex = saved.room_key_hex;
          if (saved.needsMigration) {
            if (C.bytesToHex(C.deriveRoomMasterKey(password,authData.room.e2ee_salt)) !== roomKeyHex) throw new Error("请使用原房间口令升级凭证");
            await vault.save(saved,password);
          }
        } else {
          ({authData,roomKeyHex} = await performEncryptedJoin(roomID,password,devName,devInfo.platform));
          await vault.save({room_id:roomID,display_name:authData.room.display_name,device_id:authData.device_id,
            device_secret:authData.device_secret,device_name:authData.device_name,is_owner:authData.is_owner,
            server_id:authData.server_id,room_key_hex:roomKeyHex},password);
        }
        $("room-pass-input").value = "";
        enterRoomSession(authData, roomKeyHex);
      } catch (err) {
        $("auth-error").textContent = err.message;
        $("room-pass-input").focus();
      } finally {
        btn.disabled = false;
        btn.textContent = "进入房间";
      }
    });

    $("send-text-btn").addEventListener("click", async (event) => {
      const button = event.currentTarget;
      const ta = $("text-share-input");
      const val = ta.value;
      if (!val.trim()) { ta.focus(); return; }
      button.disabled = true;
      try {
        const enc = encryptTextItem(val);
        await apiFetch(`/api/rooms/${encodeURIComponent(state.room.room_id)}/text`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            text_content: enc.textContent,
            enc_meta: enc.encMeta
          })
        });
        if (ta.value === val) ta.value = "";
        showToast("已端到端加密并推送到房间");
      } catch (err) {
        showToast("发送失败: " + err.message);
      } finally { button.disabled = false; }
    });

    $("text-share-input").addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
        $("send-text-btn").click();
      }
    });

    const dz = $("dropzone");
    const fileInput = $("file-input");
    dz.addEventListener("click", () => fileInput.click());
    dz.addEventListener("dragover", (e) => {
      e.preventDefault();
      dz.classList.add("dragover");
    });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      Array.from(e.dataTransfer.files || []).forEach(uploadSingleFile);
    });
    fileInput.addEventListener("change", () => {
      Array.from(fileInput.files || []).forEach(uploadSingleFile);
      fileInput.value = "";
    });

    $("open-qr-btn").addEventListener("click", openQRModal);
    $("open-devices-btn").addEventListener("click", openDevicesModal);

    $("destroy-room-btn").addEventListener("click", () => openDialog("destroy-modal"));
    $("confirm-destroy-btn").addEventListener("click", handleConfirmDestroyCurrentRoom);

    $("leave-room-btn").addEventListener("click", openLeaveModal);
    $("leave-keep-btn").addEventListener("click", () => handleLeaveChoice(true));
    $("leave-delete-btn").addEventListener("click", () => handleLeaveChoice(false));

    window.addEventListener("beforeunload", (e) => {
      if (state.room && !state.intentionalExit) {
        e.preventDefault();
        e.returnValue = "";
      }
    });

    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.getAttribute("data-close-modal");
        $(id).close();
      });
    });
  }

  document.addEventListener("pointerdown", () => document.documentElement.classList.add("pointer-input"), true);
  document.addEventListener("keydown", () => document.documentElement.classList.remove("pointer-input"), true);
  document.addEventListener("DOMContentLoaded", init);
})();
