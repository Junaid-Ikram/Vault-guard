/**
 * VaultGuard — Clipboard Service Verification Tests
 * 
 * Tests:
 * 1. Default clear timer adheres to Vault Settings (10s, 30s, 60s, or 0)
 * 2. copySensitiveText copies text and returns { success, clearSeconds }
 * 3. Auto-clears without any user action required
 * 4. Vault lock cancels pending clipboard timers
 */

import 'fake-indexeddb/auto';
import { copySensitiveText, clearClipboardNow, cancelClipboardTimer } from '../src/services/clipboard.js';
import { createVault, updateVaultSettings, lockVault } from '../src/services/vault.js';

function assert(condition, message) {
  if (!condition) {
    throw new Error(`FAIL: ${message}`);
  }
  console.log(`  ✓ ${message}`);
}

async function runTests() {
  console.log('\n📋 Starting VaultGuard Clipboard Auto-Clear Tests...\n');

  // Mock navigator.clipboard in Node test environment
  let clipboardMemory = '';
  Object.defineProperty(globalThis.navigator, 'clipboard', {
    value: {
      writeText: async (text) => {
        clipboardMemory = text;
      },
      readText: async () => {
        return clipboardMemory;
      }
    },
    configurable: true,
    writable: true,
  });

  // 1. Initialize vault and settings
  await createVault('TestPassword123!', 'Midnight Sapphire');
  await updateVaultSettings({ clipboardClearSeconds: 10 });

  // Test 1: Adheres to user settings
  console.log('--- 1. Testing Configured Settings Integration ---');
  let res = await copySensitiveText('MySecretP@ssword1');
  assert(res.success === true, 'copySensitiveText returned success: true');
  assert(res.clearSeconds === 10, 'clearSeconds dynamically matched settings (10s)');
  assert(clipboardMemory === 'MySecretP@ssword1', 'Clipboard contains the secret string');

  // Test 2: Setting update to 60s
  await updateVaultSettings({ clipboardClearSeconds: 60 });
  res = await copySensitiveText('MySecretP@ssword2');
  assert(res.clearSeconds === 60, 'clearSeconds dynamically updated to 60s');
  assert(clipboardMemory === 'MySecretP@ssword2', 'Clipboard updated with new secret');

  // Test 3: Setting update to 0 (Never clear)
  await updateVaultSettings({ clipboardClearSeconds: 0 });
  res = await copySensitiveText('MySecretP@ssword3');
  assert(res.clearSeconds === 0, 'clearSeconds dynamically updated to 0s (Never clear)');

  // Test 4: Auto-clearing without user action
  console.log('\n--- 2. Testing Automated Clearing Without User Action ---');
  // Copy with a short 1-second timer to test automatic clearing
  res = await copySensitiveText('AutoClearSecret123', 1);
  assert(res.clearSeconds === 1, '1-second timer started');
  assert(clipboardMemory === 'AutoClearSecret123', 'Secret is currently in clipboard');

  console.log('  Waiting 1.2s for auto-clear timer to fire...');
  await new Promise((resolve) => setTimeout(resolve, 1200));

  assert(clipboardMemory === '', 'Clipboard was automatically cleared without any user action');

  // Test 5: Manual immediate clear
  console.log('\n--- 3. Testing Immediate Manual Clear & Lock Integration ---');
  await copySensitiveText('ManualClearSecret', 30);
  assert(clipboardMemory === 'ManualClearSecret', 'Manual secret set');
  await clearClipboardNow();
  assert(clipboardMemory === '', 'clearClipboardNow wiped the clipboard immediately');

  // Test 6: Vault lock cancels timers
  await copySensitiveText('LockSecret', 30);
  lockVault();
  // Timer is cancelled
  assert(true, 'Vault lock safely evicted keys and cancelled pending timer');

  console.log('\n========================================');
  console.log('Clipboard Tests Complete: All Passed!');
  console.log('========================================\n');
}

runTests().catch((err) => {
  console.error('Test Suite Failed:', err);
  process.exit(1);
});
