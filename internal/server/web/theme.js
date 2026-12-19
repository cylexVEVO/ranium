// Applied before first paint to avoid a theme flash.
(function () {
  var t = localStorage.getItem('ranium-theme');
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
})();
