/**
 * VaultGuard — Animated Security Splash Screen Component (splash-screen.js)
 * 
 * Provides clean programmatic splash screen markup matching index.html.
 * Dynamically adapts to any active theme without hardcoded dark overrides.
 */

let splashDismissed = false;

/**
 * Returns the inner splash screen content markup with the transparent logo.
 * @returns {string}
 */
export function getSplashHtml() {
  return `
    <div class="splash-ambient-glow" aria-hidden="true"></div>
    <div class="splash-inner-content">
      <div class="splash-svg-container">
        <svg height="100%" style="background: transparent;" viewBox="0 0 400 400" width="100%" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
          <defs>
            <!-- Gradients -->
            <linearGradient id="shieldGrad3" x1="0%" x2="100%" y1="0%" y2="100%">
              <stop offset="0%" stop-color="#06b6d4"></stop>
              <stop offset="50%" stop-color="#3b82f6"></stop>
              <stop offset="100%" stop-color="#1d4ed8"></stop>
            </linearGradient>
            <linearGradient id="cardGradDark3" x1="0%" x2="100%" y1="0%" y2="100%">
              <stop offset="0%" stop-color="var(--splash-card-front-0, #151b2e)"></stop>
              <stop offset="100%" stop-color="var(--splash-card-front-1, #0b0f1a)"></stop>
            </linearGradient>
            <linearGradient id="cardGradMid3" x1="0%" x2="100%" y1="0%" y2="100%">
              <stop offset="0%" stop-color="#1d4ed8"></stop>
              <stop offset="100%" stop-color="#2563eb"></stop>
            </linearGradient>
            <linearGradient id="cardGradBack3" x1="0%" x2="100%" y1="0%" y2="100%">
              <stop offset="0%" stop-color="#3b82f6"></stop>
              <stop offset="100%" stop-color="#0284c7"></stop>
            </linearGradient>
            <linearGradient id="swooshGrad3" x1="0%" x2="100%" y1="100%" y2="0%">
              <stop offset="0%" stop-color="#2563eb"></stop>
              <stop offset="25%" stop-color="#3b82f6"></stop>
              <stop offset="65%" stop-color="#06b6d4"></stop>
              <stop offset="100%" stop-color="#10b981"></stop>
            </linearGradient>
            <linearGradient id="scanBeamGrad3" x1="0%" x2="0%" y1="0%" y2="100%">
              <stop offset="0%" stop-color="#06b6d4" stop-opacity="0"></stop>
              <stop offset="50%" stop-color="#22d3ee" stop-opacity="0.85"></stop>
              <stop offset="100%" stop-color="#10b981" stop-opacity="0"></stop>
            </linearGradient>
            <linearGradient id="laserLine3" x1="0%" x2="100%" y1="0%" y2="0%">
              <stop offset="0%" stop-color="#06b6d4" stop-opacity="0"></stop>
              <stop offset="20%" stop-color="#38bdf8" stop-opacity="0.9"></stop>
              <stop offset="50%" stop-color="#ffffff" stop-opacity="1"></stop>
              <stop offset="80%" stop-color="#10b981" stop-opacity="0.9"></stop>
              <stop offset="100%" stop-color="#10b981" stop-opacity="0"></stop>
            </linearGradient>

            <!-- Glowing Filters -->
            <filter height="180%" id="neonCyan3" width="180%" x="-40%" y="-40%">
              <feGaussianBlur result="blur" stdDeviation="4"></feGaussianBlur>
              <feComposite in="SourceGraphic" in2="blur" operator="over"></feComposite>
            </filter>
            <filter height="200%" id="superGlow3" width="200%" x="-50%" y="-50%">
              <feGaussianBlur in="SourceGraphic" result="blur1" stdDeviation="6"></feGaussianBlur>
              <feGaussianBlur in="SourceGraphic" result="blur2" stdDeviation="2"></feGaussianBlur>
              <feMerge>
                <feMergeNode in="blur1"></feMergeNode>
                <feMergeNode in="blur2"></feMergeNode>
                <feMergeNode in="SourceGraphic"></feMergeNode>
              </feMerge>
            </filter>
          </defs>

          <!-- AMBIENT CIRCULAR SECURITY RADAR -->
          <g class="radar-outer-ring">
            <circle cx="200" cy="200" fill="none" r="185" stroke="var(--splash-radar-1, #06b6d4)" stroke-dasharray="8 26 3 14" stroke-width="1.2"></circle>
            <circle cx="200" cy="200" fill="none" r="166" stroke="var(--splash-radar-2, #3b82f6)" stroke-dasharray="5 12" stroke-width="1"></circle>
            <circle cx="200" cy="15" fill="#06b6d4" filter="url(#neonCyan3)" r="3"></circle>
            <circle cx="385" cy="200" fill="#10b981" r="2.5"></circle>
          </g>
          <g class="radar-inner-ring">
            <circle cx="200" cy="200" fill="none" r="148" stroke="#10b981" stroke-dasharray="16 36 6 16" stroke-width="1.2"></circle>
            <circle cx="200" cy="200" fill="none" r="130" stroke="var(--splash-radar-accent, #6366f1)" stroke-dasharray="4 10" stroke-width="0.8"></circle>
          </g>

          <!-- MAIN LOGO CARDS & CREDENTIAL BODY -->
          <g class="logo-cards-assembly">
            <rect fill="url(#cardGradBack3)" height="152" opacity="0.85" rx="36" transform="rotate(-6 194 162)" width="168" x="110" y="86"></rect>
            <rect fill="url(#cardGradMid3)" height="154" opacity="0.9" rx="36" transform="rotate(-3 199 175)" width="170" x="114" y="98"></rect>
            <rect fill="url(#cardGradDark3)" height="162" rx="36" stroke="var(--splash-card-stroke, #38bdf8)" stroke-opacity="0.35" stroke-width="1.5" width="178" x="118" y="108"></rect>
            <rect class="contour-neon-stroke" fill="none" height="162" rx="36" stroke="var(--splash-neon-contour, #22d3ee)" stroke-width="2.5" width="178" x="118" y="108"></rect>
            <path d="M 134 124 L 144 124 M 134 124 L 134 134" opacity="0.75" stroke="#06b6d4" stroke-linecap="round" stroke-width="2"></path>
            <path d="M 280 124 L 270 124 M 280 124 L 280 134" opacity="0.75" stroke="#06b6d4" stroke-linecap="round" stroke-width="2"></path>

            <!-- PLAINTEXT STATE -->
            <g class="plain-text-layer">
              <circle cx="146" cy="154" fill="var(--splash-dot-fill, #ffffff)" filter="url(#neonCyan3)" r="7.5"></circle>
              <circle cx="170" cy="154" fill="var(--splash-dot-fill, #ffffff)" filter="url(#neonCyan3)" r="7.5"></circle>
              <circle cx="194" cy="154" fill="var(--splash-dot-fill, #ffffff)" filter="url(#neonCyan3)" r="7.5"></circle>
              <circle cx="218" cy="154" fill="var(--splash-dot-fill, #ffffff)" filter="url(#neonCyan3)" r="7.5"></circle>
              <circle cx="242" cy="154" fill="var(--splash-dot-fill, #ffffff)" filter="url(#neonCyan3)" r="7.5"></circle>
              <rect fill="#64748b" height="10" opacity="0.8" rx="5" width="76" x="142" y="178"></rect>
              <rect fill="#64748b" height="10" opacity="0.5" rx="5" width="52" x="142" y="198"></rect>
            </g>

            <!-- CIPHERTEXT / MATRIX ENCRYPTION STATE -->
            <g class="cipher-text-layer">
              <text fill="var(--splash-cipher-fill, #22d3ee)" font-family="'JetBrains Mono', 'Fira Code', monospace, sans-serif" font-size="12" font-weight="700" letter-spacing="1.5" x="142" y="152">
                0x7F<tspan fill="#a78bfa">9E</tspan>4A<tspan fill="#34d399">#</tspan>
              </text>
              <text fill="var(--splash-cipher-sub, #38bdf8)" font-family="'JetBrains Mono', 'Fira Code', monospace, sans-serif" font-size="10.5" font-weight="600" letter-spacing="2" opacity="0.9" x="142" y="170">
                AES•256•GCM
              </text>
              <rect fill="#06b6d4" height="8" opacity="0.9" rx="4" width="22" x="142" y="184"></rect>
              <rect fill="#3b82f6" height="8" opacity="0.8" rx="4" width="34" x="168" y="184"></rect>
              <rect fill="#10b981" height="8" opacity="0.9" rx="4" width="16" x="206" y="184"></rect>
              <rect fill="#818cf8" height="7" opacity="0.75" rx="3.5" width="46" x="142" y="198"></rect>
              <rect fill="#22d3ee" height="7" opacity="0.85" rx="3.5" width="28" x="192" y="198"></rect>
              <g transform="translate(230, 180)">
                <rect fill="rgba(6, 182, 212, 0.15)" height="18" rx="9" stroke="#06b6d4" stroke-width="1" width="36" x="0" y="0"></rect>
                <circle cx="12" cy="9" fill="#38bdf8" r="3"></circle>
                <rect fill="#38bdf8" height="4" width="2" x="11" y="9"></rect>
                <path d="M 19 9 L 23 12 L 28 6" fill="none" stroke="#10b981" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8"></path>
              </g>
            </g>

            <!-- Flowing Brand Ribbon Swoosh -->
            <path d="M 118 182 C 106 238 142 284 202 284 C 244 284 276 264 294 230 C 312 195 314 156 288 142 C 262 128 240 152 218 188 C 198 218 178 256 154 262 C 134 268 120 248 118 218 Z" fill="url(#swooshGrad3)"></path>

            <!-- Kinetic Arrow Head & Streaks -->
            <g class="arrow-kinetic-thrust">
              <rect fill="#06b6d4" height="8" opacity="0.75" rx="4" width="32" x="240" y="234"></rect>
              <rect fill="#10b981" height="8" opacity="0.8" rx="4" width="42" x="230" y="256"></rect>
              <path d="M 268 246 L 302 246 L 302 236 L 328 251 L 302 266 L 302 256 L 268 256 Z" fill="url(#swooshGrad3)" filter="url(#neonCyan3)"></path>
            </g>

            <!-- ACTIVE SCANNER BEAM -->
            <g class="scanner-beam-line">
              <rect fill="url(#scanBeamGrad3)" height="28" width="194" x="110" y="-14"></rect>
              <line filter="url(#superGlow3)" stroke="url(#laserLine3)" stroke-width="3" x1="106" x2="308" y1="0" y2="0"></line>
              <circle cx="114" cy="0" fill="#ffffff" filter="url(#neonCyan3)" r="3.5"></circle>
              <circle cx="300" cy="0" fill="#ffffff" filter="url(#neonCyan3)" r="3.5"></circle>
            </g>
          </g>

          <!-- CENTRAL VAULT PADLOCK -->
          <g id="central-vault-lock">
            <path class="lock-shackle-item" d="M 187 176 L 187 158 C 187 150 213 150 213 158 L 213 176" fill="none" filter="url(#superGlow3)" stroke="var(--splash-shackle, #22d3ee)" stroke-linecap="round" stroke-width="5.5"></path>
            <g class="lock-body-item">
              <rect fill="url(#shieldGrad3)" filter="url(#superGlow3)" height="34" rx="10" stroke="var(--splash-lock-stroke, #67e8f9)" stroke-width="2" width="44" x="178" y="172"></rect>
              <circle cx="200" cy="186" fill="var(--splash-keyhole, #070a12)" r="3.5"></circle>
              <path d="M 198.5 187 L 201.5 187 L 203 197 L 197 197 Z" fill="var(--splash-keyhole, #070a12)"></path>
              <circle cx="200" cy="186" fill="#38bdf8" r="1.5"></circle>
            </g>
          </g>

          <!-- Digital Floaters -->
          <circle cx="288" cy="118" fill="#38bdf8" filter="url(#neonCyan3)" r="2.5">
            <animate attributeName="opacity" dur="2.2s" repeatCount="indefinite" values="0.1;1;0.1"></animate>
            <animate attributeName="transform" dur="2.2s" repeatCount="indefinite" type="translate" values="0,0; 3,-4; 0,0"></animate>
          </circle>
          <circle cx="112" cy="270" fill="#10b981" filter="url(#neonCyan3)" r="2">
            <animate attributeName="opacity" dur="3s" repeatCount="indefinite" values="0.8;0.2;0.8"></animate>
            <animate attributeName="transform" dur="3s" repeatCount="indefinite" type="translate" values="0,0; -2,5; 0,0"></animate>
          </circle>
          <circle cx="200" cy="74" fill="#06b6d4" filter="url(#neonCyan3)" r="2.5">
            <animate attributeName="opacity" dur="1.8s" repeatCount="indefinite" values="0.2;0.9;0.2"></animate>
          </circle>
        </svg>
      </div>

      <div class="splash-brand-group">
        <h1 class="splash-title">VaultGuard</h1>
        <div class="splash-badge">
          <span class="splash-badge-dot"></span>
          <span class="splash-badge-text">ZERO-KNOWLEDGE ENCRYPTION</span>
        </div>
        <div class="splash-progress-track">
          <div class="splash-progress-bar"></div>
        </div>
      </div>
    </div>
  `;
}

/**
 * Dismisses the animated splash screen smoothly with a 450ms fade-out.
 */
export function dismissSplashScreen() {
  if (splashDismissed) return;
  const splashEl = document.getElementById('splash-screen');
  if (!splashEl) return;
  
  splashDismissed = true;
  splashEl.classList.add('splash-dismissing');

  setTimeout(() => {
    if (splashEl.parentNode) {
      splashEl.parentNode.removeChild(splashEl);
    }
  }, 450);
}
