import './previews.css';

const button = document.getElementById('reveal');
button?.addEventListener('click', () => {
  const panel = document.getElementById('preview-batch');
  panel.hidden = !panel.hidden;
  button.setAttribute('aria-expanded', String(!panel.hidden));
});
