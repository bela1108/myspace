const intro = document.getElementById('status');
if (intro) {
  intro.dataset.client = 'ready';
  window.moduleStarted = performance.now();
}
