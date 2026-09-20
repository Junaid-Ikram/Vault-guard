/**
 * VaultGuard — Encoding & Buffer Utilities (encoding.js)
 * 
 * Provides safe conversions between ArrayBuffer, Uint8Array, Base64, Base32, and UTF-8 strings.
 * Zero external dependencies — uses native Web Crypto and standard APIs.
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * Converts an ArrayBuffer or Uint8Array to a standard Base64 string.
 * @param {ArrayBuffer|Uint8Array} buffer 
 * @returns {string} Base64 string
 */
export function arrayBufferToBase64(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = '';
  const len = bytes.byteLength;
  for (let i = 0; i < len; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Converts a Base64 string to an ArrayBuffer.
 * @param {string} base64 
 * @returns {ArrayBuffer}
 */
export function base64ToArrayBuffer(base64) {
  const binaryString = atob(base64.trim());
  const len = binaryString.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes.buffer;
}

/**
 * Converts a Base64 string directly to a Uint8Array.
 * @param {string} base64 
 * @returns {Uint8Array}
 */
export function base64ToUint8Array(base64) {
  return new Uint8Array(base64ToArrayBuffer(base64));
}

/**
 * Converts a Uint8Array or ArrayBuffer to a Base32 string (RFC 4648).
 * Used for human-readable recovery keys.
 * @param {Uint8Array|ArrayBuffer} input 
 * @returns {string} Base32 string (uppercase, no padding)
 */
export function base32Encode(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let bits = 0;
  let value = 0;
  let output = '';

  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;

    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }

  return output;
}

/**
 * Decodes a Base32 string to a Uint8Array.
 * Handles spaces, hyphens, and lowercase characters gracefully.
 * @param {string} base32 
 * @returns {Uint8Array}
 */
export function base32Decode(base32) {
  const cleaned = base32.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const result = [];

  for (let i = 0; i < cleaned.length; i++) {
    const char = cleaned.charAt(i);
    const index = BASE32_ALPHABET.indexOf(char);
    if (index === -1) continue;

    value = (value << 5) | index;
    bits += 5;

    if (bits >= 8) {
      result.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }

  return new Uint8Array(result);
}

/**
 * Formats a 256-bit raw recovery key (Uint8Array or base32) into 5-character groups.
 * Example: "ABCDE-FGHIJ-KLMNO-PQRST-UVWXY-ZABCD-EFGHI-JKLMN-OPQRS"
 * @param {Uint8Array|string} keyBytesOrBase32 
 * @returns {string} Formatted recovery key
 */
export function formatRecoveryKey(keyBytesOrBase32) {
  const b32 = typeof keyBytesOrBase32 === 'string' 
    ? keyBytesOrBase32.replace(/[^A-Z2-7]/gi, '').toUpperCase()
    : base32Encode(keyBytesOrBase32);

  const chunks = [];
  for (let i = 0; i < b32.length; i += 5) {
    chunks.push(b32.slice(i, i + 5));
  }
  return chunks.join('-');
}

/**
 * Parses and normalizes a formatted recovery key into raw Base32 string.
 * @param {string} formattedKey 
 * @returns {string} Clean uppercase Base32 string
 */
export function parseRecoveryKey(formattedKey) {
  return formattedKey.replace(/[^A-Z2-7]/gi, '').toUpperCase();
}

/**
 * Encodes a string to a UTF-8 Uint8Array.
 * @param {string} str 
 * @returns {Uint8Array}
 */
export function utf8Encode(str) {
  return new TextEncoder().encode(str);
}

/**
 * Decodes a UTF-8 ArrayBuffer or Uint8Array to a string.
 * @param {ArrayBuffer|Uint8Array} buffer 
 * @returns {string}
 */
export function utf8Decode(buffer) {
  return new TextDecoder().decode(buffer);
}

/**
 * Constant-time byte comparison to prevent timing attacks.
 * @param {Uint8Array} a 
 * @param {Uint8Array} b 
 * @returns {boolean}
 */
export function timingSafeEqual(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}
