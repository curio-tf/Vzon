import { VzonError, b64 } from './util.js';
export class HttpTransport {
  constructor({ baseUrl = '', prefix = '/api/e2ee', headers = async () => ({}), fetchImpl } = {}) {
    this.base = baseUrl.replace(/\/$/, '') + prefix;
    this.headers = headers;
    this.fetch = fetchImpl || globalThis.fetch.bind(globalThis);
  }
  async _call(method, path, body) {
    let res;
    try { res = await this.fetch(this.base + path, { method, headers: { 'content-type': 'application/json', ...(await this.headers()) }, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'same-origin' }); }
    catch (e) { throw new VzonError('NETWORK', `Cannot reach server: ${e.message}`); }
    const data = await res.json().catch(() => ({}));
    if (res.ok) return data;
    if (res.status === 401) throw new VzonError('UNAUTHORIZED', data.error || 'unauthorized');
    if (res.status === 403 && data.error === 'DEVICE_REVOKED') throw new VzonError('DEVICE_REVOKED', 'This device has been revoked');
    if (res.status === 409 && data.error === 'STALE_DEVICES') throw new VzonError('STALE_DEVICES', 'Recipient device list changed', { stale: data.stale });
    throw new VzonError(data.error || 'SERVER_ERROR', data.message || `HTTP ${res.status}`, { status: res.status });
  }
  publishDevice(b) { return this._call('POST', '/devices/publish', b); }
  uploadKeys(b) { return this._call('POST', '/devices/keys', b); }
  async listDevices(conversationId, userId) {
    return (await this._call('GET', `/conversations/${encodeURIComponent(conversationId)}/users/${encodeURIComponent(userId)}/devices`)).devices;
  }
  claimKey(conversationId, userId, deviceId) { return this._call('POST', '/keys/claim', { conversationId, userId, deviceId }); }
  send(b) { return this._call('POST', '/messages/send', b); }
  fetchPending(limit = 100) { return this._call('GET', `/messages/pending?limit=${limit}`); }
  ack(ids) { return this._call('POST', '/messages/ack', { ids }); }
  revokeDevice(deviceId) { return this._call('POST', '/devices/revoke', { deviceId }); }
  consent(conversationId, decision) { return this._call('POST', `/conversations/${encodeURIComponent(conversationId)}/consent`, { decision }); }
  consentStatus(conversationId) { return this._call('GET', `/conversations/${encodeURIComponent(conversationId)}/consent`); }
  async uploadAttachment(conversationId, bytes) {
    const result = await this._call('POST', `/conversations/${encodeURIComponent(conversationId)}/attachments`, { dataBase64: b64(bytes) });
    return result.attachmentId;
  }
  async downloadAttachment(conversationId, attachmentId) {
    let res;
    try {
      res = await this.fetch(this.base + `/conversations/${encodeURIComponent(conversationId)}/attachments/${encodeURIComponent(attachmentId)}`, {
        method: 'GET', headers: { ...(await this.headers()) }, credentials: 'same-origin', cache: 'no-store'
      });
    } catch (e) { throw new VzonError('NETWORK', `Cannot reach server: ${e.message}`); }
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new VzonError(data.error || 'SERVER_ERROR', data.message || `HTTP ${res.status}`, { status: res.status });
    }
    return new Uint8Array(await res.arrayBuffer());
  }
}
