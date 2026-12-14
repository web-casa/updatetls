(() => {
  const host = window.location.hostname;
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1') return;
  const _paq = (window._paq = window._paq || []);
  _paq.push(['trackPageView']);
  _paq.push(['enableLinkTracking']);
  const u = 'https://analytics.hicyou.de/';
  _paq.push(['setTrackerUrl', u + 'matomo.php']);
  _paq.push(['setSiteId', '38']);
  const d = document;
  const g = d.createElement('script');
  g.async = true;
  g.src = u + 'matomo.js';
  const s = d.getElementsByTagName('script')[0];
  if (s && s.parentNode) {
    s.parentNode.insertBefore(g, s);
  } else {
    d.head.appendChild(g);
  }
})();
