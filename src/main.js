/**
 * VaultGuard — Main Application Bootstrap
 */

import './styles/index.css';
import './styles/components.css';
import './styles/screens.css';

import { initApp } from './app.js';

// Register Service Worker for offline PWA operation
if ('serviceWorker' in navigator && import.meta.env.PROD) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js').catch(() => {
      // Quietly handled in production
    });
  });
}

// Bootstrap application shell
document.addEventListener('DOMContentLoaded', () => {
  const appEl = document.getElementById('app');
  if (appEl) {
    initApp(appEl);
  }
});
