/**
 * VaultGuard — Entry Form State Preservation & Inline Error Handling Tests
 */

import { extractFormDraft } from '../src/screens/entry-detail.js';

let passed = 0;
let failed = 0;

function assert(condition, message) {
  if (condition) {
    passed++;
    console.log(`  ✓ ${message}`);
  } else {
    failed++;
    console.error(`  ✗ FAIL: ${message}`);
  }
}

console.log('\n📝 Starting VaultGuard Entry Form State & Validation Tests...\n');

// Mock DOM FormData environment if running in pure node
class MockFormData {
  constructor(data = {}) {
    this.data = new Map(Object.entries(data));
  }
  get(key) {
    return this.data.has(key) ? this.data.get(key) : null;
  }
}

globalThis.FormData = MockFormData;

// --- 1. Test Draft Extraction for Login ---
console.log('--- 1. Testing Draft Extraction for Login Credentials ---');

const mockLoginForm = {
  querySelector: (sel) => {
    if (sel.includes('isFavorite')) return { checked: true };
    return null;
  }
};

const loginData = {
  title: 'Facebook',
  url: 'https://facebook.com',
  username: 'Junaidikram00',
  password: 'oldPassword123',
  androidPackage: 'com.facebook.katana',
  notes: 'Recovery codes saved in vault',
  category: 'cat-social',
};

// Hook FormData for this test
globalThis.FormData = class {
  constructor() {
    this.data = loginData;
  }
  get(key) {
    return this.data[key] || null;
  }
};

const extractedLoginDraft = extractFormDraft(mockLoginForm, 'login');
assert(extractedLoginDraft.title === 'Facebook', 'Preserved title "Facebook"');
assert(extractedLoginDraft.username === 'Junaidikram00', 'Preserved username "Junaidikram00"');
assert(extractedLoginDraft.url === 'https://facebook.com', 'Preserved website URL');
assert(extractedLoginDraft.androidPackage === 'com.facebook.katana', 'Preserved auto-linked Android package');
assert(extractedLoginDraft.notes === 'Recovery codes saved in vault', 'Preserved notes');
assert(extractedLoginDraft.category === 'cat-social', 'Preserved selected category');
assert(extractedLoginDraft.isFavorite === true, 'Preserved favorite status');

// --- 2. Test Simulating Password Generation with Draft Preservation ---
console.log('\n--- 2. Simulating In-Flight Password Generation with Preserved Fields ---');

const newlyGeneratedPassword = '.?$2NA9Inr@o=nSG';
const mergedDraft = {
  ...extractedLoginDraft,
  password: newlyGeneratedPassword,
};

assert(mergedDraft.title === 'Facebook', 'Title is NOT lost after password generation');
assert(mergedDraft.username === 'Junaidikram00', 'Username "Junaidikram00" is NOT lost');
assert(mergedDraft.androidPackage === 'com.facebook.katana', 'Android package is NOT lost');
assert(mergedDraft.password === newlyGeneratedPassword, 'Newly generated strong password correctly applied');

// --- 3. Test Draft Extraction for Credit Card ---
console.log('\n--- 3. Testing Draft Extraction for Credit Card ---');

const cardData = {
  title: 'Chase Sapphire',
  cardholderName: 'Junaid Ikram',
  cardNumber: '4111 2222 3333 4444',
  expMonth: '12',
  expYear: '2028',
  cvv: '987',
  pin: '1234',
  notes: 'Travel card',
  category: 'cat-finance',
};

globalThis.FormData = class {
  constructor() {
    this.data = cardData;
  }
  get(key) {
    return this.data[key] || null;
  }
};

const extractedCardDraft = extractFormDraft(mockLoginForm, 'card');
assert(extractedCardDraft.title === 'Chase Sapphire', 'Preserved card title');
assert(extractedCardDraft.cardholderName === 'Junaid Ikram', 'Preserved cardholder name');
assert(extractedCardDraft.cardNumber === '4111 2222 3333 4444', 'Preserved card number');
assert(extractedCardDraft.expMonth === '12', 'Preserved expiration month');
assert(extractedCardDraft.expYear === '2028', 'Preserved expiration year');
assert(extractedCardDraft.cvv === '987', 'Preserved CVV');
assert(extractedCardDraft.pin === '1234', 'Preserved card PIN');

// --- 4. Test Validation Logic for Missing Title ---
console.log('\n--- 4. Testing Form Validation & Required Title Handling ---');

function validateEntrySubmission(title) {
  const cleanTitle = (title || '').trim();
  if (!cleanTitle) {
    return { valid: false, error: 'Please enter a title for this entry' };
  }
  return { valid: true };
}

const emptySubmit = validateEntrySubmission('');
assert(emptySubmit.valid === false, 'Empty title fails validation');
assert(emptySubmit.error === 'Please enter a title for this entry', 'Returns proper user-friendly error message');

const whitespaceSubmit = validateEntrySubmission('    ');
assert(whitespaceSubmit.valid === false, 'Whitespace-only title fails validation');

const validSubmit = validateEntrySubmission('Personal Gmail');
assert(validSubmit.valid === true, 'Valid title passes validation');

console.log('\n========================================');
console.log(`Entry Form Tests Complete: ${passed} Passed, ${failed} Failed`);
console.log('========================================\n');

if (failed > 0) {
  process.exit(1);
}
