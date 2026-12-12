const intro = document.getElementById('status');
if (intro) {
  intro.dataset.client = 'ready';
  window.moduleStarted = performance.now();
  const probe = intro.dataset.streamProbe;
  if (probe) {
    const timeline = new MutationObserver(() => {
      if (document.querySelector('[data-row="899"]')) {
        timeline.disconnect();
        navigator.sendBeacon(`/midpoint/${probe}`);
      }
    });
    timeline.observe(document.body, { subtree: true, childList: true });
    if (document.querySelector('[data-row="899"]')) {
      timeline.disconnect();
      navigator.sendBeacon(`/midpoint/${probe}`);
    }
  }
}
