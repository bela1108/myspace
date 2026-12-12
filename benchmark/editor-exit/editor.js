const waiting = [];
window.editorStats = {ordinary:0, acknowledged:0};

for (const field of document.querySelectorAll('textarea')) {
  field.addEventListener('input', () => {
    const revision = (Number(field.dataset.revision) || 0) + 1;
    field.dataset.revision = revision;
    waiting.push({row:field.name, revision, text:field.value});
  });
}

window.addEventListener('pagehide', () => {
  if (!waiting.length) return;
  void fetch('/sync', {
    method:'POST',
    body:JSON.stringify({notes:waiting.splice(0), closing:true}),
    headers:{'Content-Type':'application/json'},
    keepalive:true,
  }).catch(()=>{});
});
