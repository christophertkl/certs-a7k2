/* Shared browser/Node crypto contract. WebCrypto is available on HTTPS and localhost. */
(function (root) {
  "use strict";

  const ITERATIONS = 600000;

  function normalize(phone) {
    const digits = String(phone == null ? "" : phone).replace(/\D/g, "");
    const result = digits.length > 8 ? digits.slice(-8) : digits;
    if (result.length !== 8) {
      throw new Error("A mobile number must contain at least 8 digits.");
    }
    return result;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  }

  function hexToBytes(hex) {
    if (!/^[0-9a-f]{32}$/i.test(hex)) throw new Error("Invalid site configuration.");
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i += 1) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return bytes;
  }

  function webCrypto() {
    if (root.crypto && root.crypto.subtle) return root.crypto;
    if (typeof require === "function") return require("node:crypto").webcrypto;
    throw new Error("Secure cryptography is unavailable.");
  }

  async function hmac(key, data) {
    const crypto = webCrypto();
    const hmacKey = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, data));
  }

  async function hkdfExpand(ikm, info, length) {
    const prk = await hmac(new Uint8Array(32), ikm);
    const infoBytes = new TextEncoder().encode(info);
    const output = new Uint8Array(length);
    let previous = new Uint8Array();
    let offset = 0;
    for (let counter = 1; offset < length; counter += 1) {
      const input = new Uint8Array(previous.length + infoBytes.length + 1);
      input.set(previous);
      input.set(infoBytes, previous.length);
      input[input.length - 1] = counter;
      previous = await hmac(prk, input);
      output.set(previous.slice(0, Math.min(previous.length, length - offset)), offset);
      offset += previous.length;
    }
    return output;
  }

  async function deriveMaterial(phone, config) {
    const normalized = normalize(phone);
    if (!config || config.iterations !== ITERATIONS) throw new Error("Invalid site configuration.");
    const crypto = webCrypto();
    const password = new TextEncoder().encode(normalized);
    const passwordKey = await crypto.subtle.importKey("raw", password, "PBKDF2", false, ["deriveBits"]);
    const master = new Uint8Array(await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt: hexToBytes(config.salt), iterations: ITERATIONS },
      passwordKey,
      256,
    ));
    const [aesKey, idBytes] = await Promise.all([hkdfExpand(master, "cert-key", 32), hkdfExpand(master, "cert-id", 16)]);
    return { normalized, aesKey, blobId: bytesToHex(idBytes) };
  }

  async function decryptBlob(blobBytes, aesKey) {
    const bytes = blobBytes instanceof Uint8Array ? blobBytes : new Uint8Array(blobBytes);
    if (bytes.length < 28) throw new Error("Invalid certificate data.");
    const crypto = webCrypto();
    const key = await crypto.subtle.importKey("raw", aesKey, { name: "AES-GCM" }, false, ["decrypt"]);
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(0, 12) }, key, bytes.slice(12)));
  }

  const api = { normalize, deriveMaterial, decryptBlob, hexToBytes, bytesToHex };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.CertificateApp = api;

  function genericFailure(status) {
    status.textContent = "No certificate found for that number. Check the number you registered with, or contact the course coordinator.";
    status.className = "status error";
  }

  async function initialisePage() {
    const form = document.querySelector("#certificate-form");
    if (!form) return;
    const input = document.querySelector("#mobile");
    const button = document.querySelector("#submit");
    const status = document.querySelector("#status");
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      button.disabled = true;
      status.textContent = "Unlocking…";
      status.className = "status";
      try {
        const configResponse = await fetch("config.json", { cache: "no-store" });
        if (!configResponse.ok) throw new Error("Missing config");
        const material = await deriveMaterial(input.value, await configResponse.json());
        const blobResponse = await fetch(`blobs/${material.blobId}.bin`, { cache: "no-store" });
        if (!blobResponse.ok) throw new Error("Missing certificate");
        const pdf = await decryptBlob(new Uint8Array(await blobResponse.arrayBuffer()), material.aesKey);
        const url = URL.createObjectURL(new Blob([pdf], { type: "application/pdf" }));
        status.textContent = "Certificate unlocked — opening…";
        status.className = "status success";
        if (!window.open(url, "_blank", "noopener")) {
          // Pop-up blocked (common on mobile after an async gap): download instead.
          const link = document.createElement("a");
          link.href = url;
          link.download = "certificate.pdf";
          document.body.appendChild(link);
          link.click();
          link.remove();
        }
      } catch (_) {
        genericFailure(status);
      } finally {
        button.disabled = false;
      }
    });
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initialisePage);
    else initialisePage();
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
