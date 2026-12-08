document.querySelectorAll('.platform.disabled').forEach((card) => {
  card.addEventListener('click', () => {
    const toast = document.getElementById('toast');
    if (!toast) return;
    toast.classList.add('show');
    window.setTimeout(() => toast.classList.remove('show'), 2600);
  });
});
