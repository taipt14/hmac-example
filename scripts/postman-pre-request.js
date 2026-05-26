/**
 * Postman Pre-request Script – HMAC-SHA256 Authentication
 * =========================================================
 * Paste this into: Collection / Request → Pre-request Script tab.
 *
 * What it does:
 *   1. Reads clientId and secretKey from Postman variables
 *      (set them in Collection Variables or Environment).
 *   2. Captures the current Unix timestamp (seconds).
 *   3. Builds raw data: METHOD\nPATH\nTIMESTAMP\nBODY
 *   4. Computes HMAC-SHA256 using CryptoJS (built into Postman).
 *   5. Injects x-client-id, x-timestamp, x-signature headers.
 *
 * Setup:
 *   - Collection Variables:
 *       hmac_client_id  = client-001
 *       hmac_secret_key = my-super-secret-key-001
 */

// ── Read config from Postman variables ───────────────────────────────────────
const clientId  = pm.variables.get('hmac_client_id')  || 'client-001';
const secretKey = pm.variables.get('hmac_secret_key') || 'my-super-secret-key-001';

// ── Timestamp: Unix epoch in seconds ─────────────────────────────────────────
const timestamp = Math.floor(Date.now() / 1000).toString();

// ── Request components ────────────────────────────────────────────────────────
const method = pm.request.method.toUpperCase();          // e.g. "POST"
const path   = pm.request.url.getPath();                 // e.g. "/api/payment"
const body   = (pm.request.body && pm.request.body.raw)
               ? pm.request.body.raw
               : '';

// ── Build raw data (must match HmacUtil.buildRawData order) ──────────────────
// Format: METHOD\nPATH\nTIMESTAMP\nBODY
const rawData = [method, path, timestamp, body].join('\n');

// ── Compute HMAC-SHA256 with CryptoJS (Postman built-in) ─────────────────────
const hmacBytes = CryptoJS.HmacSHA256(rawData, secretKey);
const signature = CryptoJS.enc.Base64.stringify(hmacBytes);

// ── Inject headers into the request ──────────────────────────────────────────
pm.request.headers.upsert({ key: 'x-client-id',  value: clientId  });
pm.request.headers.upsert({ key: 'x-timestamp',  value: timestamp });
pm.request.headers.upsert({ key: 'x-signature',  value: signature });

// ── Debug output (visible in Postman Console) ─────────────────────────────────
console.log('─── HMAC Debug ───────────────────────────────');
console.log('Client ID :', clientId);
console.log('Timestamp :', timestamp);
console.log('Method    :', method);
console.log('Path      :', path);
console.log('Body      :', body);
console.log('Raw data  :\n' + rawData);
console.log('Signature :', signature);
console.log('─────────────────────────────────────────────');
