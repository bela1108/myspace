const image = document.querySelector('#proof');
if (image) {
  image.addEventListener('load', () => { document.documentElement.dataset.proof = 'ready'; });
  if (image.complete) document.documentElement.dataset.proof = 'ready';
}
