// Persist public room metadata separately from the credentials needed for reconnect.
window.LanRoomVault = (() => {
  const C = window.LanRoomCrypto;
  const legacyKey = "lanroom_rooms_e2ee_v3";
  const unlocked = new Map();
  let db;
  function legacy() {
    return JSON.parse(localStorage.getItem(legacyKey) || "{}");
  }
  function forgetLegacy(id, device) {
    const old = legacy();
    if (old[id]?.device_id !== device) return;
    delete old[id];
    if (Object.keys(old).length) localStorage.setItem(legacyKey, JSON.stringify(old));
    else localStorage.removeItem(legacyKey);
  }
  function transaction(mode, action) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction("rooms", mode);
      const request = action(tx.objectStore("rooms"));
      tx.oncomplete = () => resolve(request?.result);
      tx.onabort = () => reject(tx.error || new Error("凭证存储失败"));
    });
  }
  async function init() {
    db = await new Promise((resolve, reject) => {
      const open = indexedDB.open("lanroom-credentials-v4", 1);
      open.onupgradeneeded = () => open.result.createObjectStore("rooms", { keyPath: "room_id" });
      open.onsuccess = () => resolve(open.result);
      open.onerror = () => reject(open.error);
    });
    if (window.isSecureContext) {
      for (const entry of Object.values(legacy())) {
        if (!entry.room_id || !entry.room_key_hex || !entry.device_secret) continue;
        if (!(await transaction("readonly", s => s.get(entry.room_id)))) await save(entry);
        forgetLegacy(entry.room_id, entry.device_id);
      }
    }
  }
  function metadata(entry) {
    const {room_id, device_id, display_name, device_name, is_owner, server_id} = entry;
    return {room_id, device_id, display_name, device_name, is_owner, server_id};
  }
  async function list() {
    const rooms = new Map(Object.values(legacy()).map(e => [e.room_id, metadata(e)]));
    for (const record of await transaction("readonly", s => s.getAll())) rooms.set(record.room_id, metadata(record));
    return rooms;
  }
  async function save(entry, password) {
    const record = metadata(entry);
    const secret = C.utf8Bytes(JSON.stringify({device_secret:entry.device_secret, room_key_hex:entry.room_key_hex}));
    const aad = C.utf8Bytes(JSON.stringify([record.room_id,record.device_id]));
    record.iv = C.randomBytes(12);
    if (window.isSecureContext) {
      record.key = await crypto.subtle.generateKey({name:"AES-GCM",length:256}, false, ["encrypt","decrypt"]);
      record.sealed = await crypto.subtle.encrypt({name:"AES-GCM",iv:record.iv,additionalData:aad},record.key,secret);
    } else {
      if (!password) throw new Error("请输入房间口令以保护本机凭证");
      record.salt = "lanroom-local-v4:" + C.bytesToHex(C.randomBytes(16));
      const key = C.pbkdf2Sha256(password, record.salt, 600000);
      record.sealed = C.sealChaCha20Poly1305(key,record.iv,secret,aad);
      key.fill(0);
    }
    await transaction("readwrite", s => s.put(record));
    forgetLegacy(entry.room_id, entry.device_id);
    unlocked.set(entry.room_id,entry);
  }
  async function get(id, password) {
    const record = await transaction("readonly", s => s.get(id));
    if (!record) {
      const old = legacy()[id];
      if (old && password) return {...old, needsMigration:true};
      if (!old) return null;
      throw new Error("请在上方输入该房间的口令，升级本机保存的凭证");
    }
    const cached = unlocked.get(id);
    if (cached?.device_id === record.device_id) return cached;
    const aad = C.utf8Bytes(JSON.stringify([id,record.device_id]));
    let plain;
    if (record.key) {
      plain = await crypto.subtle.decrypt({name:"AES-GCM",iv:record.iv,additionalData:aad},record.key,record.sealed);
    } else {
      if (!password) throw new Error("请在上方输入房间口令，解锁本机保存的凭证");
      const key = C.pbkdf2Sha256(password, record.salt, 600000);
      try { plain = C.openChaCha20Poly1305(key,record.iv,record.sealed,aad); }
      catch { throw new Error("无法解锁本机房间凭证，请检查口令"); }
      finally { key.fill(0); }
    }
    const entry = {...metadata(record), ...JSON.parse(C.utf8Decode(new Uint8Array(plain)))};
    unlocked.set(id,entry);
    return entry;
  }
  async function remove(id,device) {
    await transaction("readwrite", store => {
      const req = store.get(id);
      req.onsuccess = () => { if (req.result?.device_id === device) store.delete(id); };
      return req;
    });
    forgetLegacy(id,device);
    if (unlocked.get(id)?.device_id === device) unlocked.delete(id);
  }
  return {init,list,save,get,remove};
})();