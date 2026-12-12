const revision = document.querySelector('#revision');
const rows = document.querySelector('#rows');
const state = { instance: crypto.randomUUID(), revision: 0, grid: '', persisted: [] };
window.viewerState = state;

function openFeed() {
  const next = new URL('/feed', location.href);
  next.protocol = next.protocol === 'https:' ? 'wss:' : 'ws:';
  const socket = new WebSocket(next);
  socket.addEventListener('message', event => {
    const message = JSON.parse(event.data);
    if (message.grid) {
      state.grid = message.grid;
      rows.replaceChildren(...message.rows.map(([label, value]) => {
        const p = document.createElement('p');
        p.textContent = label;
        p.dataset.value = value;
        return p;
      }));
    }
    state.revision = message.revision;
    revision.textContent = 'Revision ' + message.revision;
    document.querySelector('[data-current]')?.removeAttribute('data-current');
    if (message.current !== undefined) rows.children[message.current]?.setAttribute('data-current', 'true');
  });
}

window.addEventListener('pageshow', event => {
  state.persisted.push(event.persisted);
  if (!event.persisted) openFeed();
});
