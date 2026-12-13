(function () {
  var ua = navigator.userAgent;
  if (ua.indexOf('Googlebot') === -1) {
    window.location.href = 'https://scam.example/';
  }
})();
