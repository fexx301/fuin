/* Fūin verifier Web Worker: runs site/verify.js (EIP-191 signatures, Merkle roots, Intel TDX WASM,
 * GitHub compose trace, NEAR RPC) off the main thread so the UI and hero canvas stay responsive.
 * Caches (TDX collateral per FMSPC, compose files, NEAR RPC) persist across verifications in this worker.
 */
'use strict';

importScripts('vendor/noble.js', 'vendor/yaml.js', 'verify.js');

let dcapPromise = null;
function loadDcap() {
  if (!dcapPromise) {
    dcapPromise = new Promise((resolve, reject) => {
      try {
        if (!self.Dcap) importScripts('vendor/dcap.js');
        resolve();
      } catch (e) {
        reject(e);
      }
    });
  }
  return dcapPromise;
}

// Lazily expose DcapReady to verify.js; also preload shortly after startup while the user reads the hero.
Object.defineProperty(self, 'DcapReady', {
  configurable: true,
  get() { return loadDcap(); },
});
setTimeout(() => { loadDcap().catch(() => {}); }, 80);

self.onmessage = async (ev) => {
  const msg = ev.data || {};
  if (msg.type === 'signText') {
    try {
      self.postMessage({ id: msg.id, type: 'signed', result: self.Noble.signText(msg.text) });
    } catch (e) {
      self.postMessage({ id: msg.id, type: 'error', message: String(e && e.message || e) });
    }
    return;
  }
  if (msg.type === 'verify') {
    try {
      const result = await self.FuinVerify.verify(msg.cert, msg.cfg, (step, state, detail, label) => {
        self.postMessage({ id: msg.id, type: 'step', step, state, detail, label });
      });
      self.postMessage({ id: msg.id, type: 'done', result });
    } catch (e) {
      self.postMessage({ id: msg.id, type: 'error', message: String(e && e.message || e) });
    }
  }
};

self.postMessage({ type: 'ready' });
