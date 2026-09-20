/**
 * VaultGuard — Secure Password Generator & Strength Meter (password-generator.js)
 * 
 * SECURITY RULE: Uses crypto.getRandomValues() exclusively for all randomness.
 * NEVER uses Math.random().
 */

export const CHAR_SETS = {
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  numbers: '0123456789',
  symbols: '!@#$%^&*()_+-=[]{}|;:,.<>?',
  ambiguous: 'Il1O0`~|;:\'"',
};

/**
 * Generates a cryptographically secure random integer in range [0, max).
 * Uses rejection sampling to eliminate modulo bias.
 * 
 * @param {number} max 
 * @returns {number}
 */
function secureRandomInt(max) {
  if (max <= 0) return 0;
  const limit = Math.floor(0x100000000 / max) * max;
  const array = new Uint32Array(1);
  do {
    crypto.getRandomValues(array);
  } while (array[0] >= limit);
  return array[0] % max;
}

/**
 * Generates a cryptographically secure random password based on specified options.
 * 
 * @param {object} [options]
 * @param {number} [options.length=16] - Length between 8 and 64
 * @param {boolean} [options.uppercase=true]
 * @param {boolean} [options.lowercase=true]
 * @param {boolean} [options.numbers=true]
 * @param {boolean} [options.symbols=true]
 * @param {boolean} [options.avoidAmbiguous=false]
 * @returns {{ password: string, strength: { score: number, label: string } }}
 */
export function generatePassword(options = {}) {
  const {
    length = 16,
    uppercase = true,
    lowercase = true,
    numbers = true,
    symbols = true,
    avoidAmbiguous = false,
  } = options;

  const validLength = Math.max(8, Math.min(64, length));

  let pool = '';
  const requiredChars = [];

  let upperChars = CHAR_SETS.uppercase;
  let lowerChars = CHAR_SETS.lowercase;
  let numberChars = CHAR_SETS.numbers;
  let symbolChars = CHAR_SETS.symbols;

  if (avoidAmbiguous) {
    const ambRegex = new RegExp(`[${CHAR_SETS.ambiguous.replace(/[-[\]{}()*+?.,\\^$|#\s]/g, '\\$&')}]`, 'g');
    upperChars = upperChars.replace(ambRegex, '');
    lowerChars = lowerChars.replace(ambRegex, '');
    numberChars = numberChars.replace(ambRegex, '');
    symbolChars = symbolChars.replace(ambRegex, '');
  }

  if (uppercase && upperChars.length > 0) {
    pool += upperChars;
    requiredChars.push(upperChars[secureRandomInt(upperChars.length)]);
  }
  if (lowercase && lowerChars.length > 0) {
    pool += lowerChars;
    requiredChars.push(lowerChars[secureRandomInt(lowerChars.length)]);
  }
  if (numbers && numberChars.length > 0) {
    pool += numberChars;
    requiredChars.push(numberChars[secureRandomInt(numberChars.length)]);
  }
  if (symbols && symbolChars.length > 0) {
    pool += symbolChars;
    requiredChars.push(symbolChars[secureRandomInt(symbolChars.length)]);
  }

  // Fallback if user unchecks all
  if (pool.length === 0) {
    pool = CHAR_SETS.lowercase + CHAR_SETS.numbers;
    requiredChars.push(pool[secureRandomInt(pool.length)]);
  }

  const passwordChars = [...requiredChars];

  while (passwordChars.length < validLength) {
    passwordChars.push(pool[secureRandomInt(pool.length)]);
  }

  // Fisher-Yates shuffle using secureRandomInt
  for (let i = passwordChars.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    const temp = passwordChars[i];
    passwordChars[i] = passwordChars[j];
    passwordChars[j] = temp;
  }

  const password = passwordChars.join('');
  const strength = calculatePasswordStrength(password);

  return { password, strength };
}

/**
 * Evaluates password strength and returns a score (0 to 100), label, and color hint.
 * 
 * @param {string} password 
 * @returns {{ score: number, label: string, color: string, feedback: string[] }}
 */
export function calculatePasswordStrength(password) {
  if (!password || typeof password !== 'string') {
    return { score: 0, label: 'Very Weak', color: 'var(--color-danger)', feedback: ['Enter a password'] };
  }

  let score = 0;
  const feedback = [];

  // Length scoring
  if (password.length >= 8) score += 20;
  if (password.length >= 12) score += 25;
  if (password.length >= 16) score += 15;
  if (password.length >= 20) score += 10;

  // Character variety scoring
  let poolSize = 0;
  if (/[a-z]/.test(password)) { score += 10; poolSize += 26; }
  else { feedback.push('Add lowercase letters'); }

  if (/[A-Z]/.test(password)) { score += 10; poolSize += 26; }
  else { feedback.push('Add uppercase letters'); }

  if (/[0-9]/.test(password)) { score += 10; poolSize += 10; }
  else { feedback.push('Add numbers'); }

  if (/[^a-zA-Z0-9]/.test(password)) { score += 10; poolSize += 32; }
  else { feedback.push('Add symbols'); }

  // Penalize common patterns
  if (/^[a-zA-Z]+$/.test(password) || /^[0-9]+$/.test(password)) {
    score = Math.max(10, score - 20);
  }
  if (/(.)\1{2,}/.test(password)) {
    score = Math.max(10, score - 10);
    feedback.push('Avoid repeated characters');
  }

  score = Math.min(100, Math.max(5, score));

  let label = 'Very Weak';
  let color = 'var(--color-danger)';

  if (score >= 80) {
    label = 'Very Strong';
    color = 'var(--color-success)';
  } else if (score >= 60) {
    label = 'Strong';
    color = '#34d399';
  } else if (score >= 40) {
    label = 'Fair';
    color = 'var(--color-warning)';
  } else if (score >= 20) {
    label = 'Weak';
    color = '#fb923c';
  }

  return { score, label, color, feedback };
}
