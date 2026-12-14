function greet(name) {
  return 'Hello, ' + name + '!';
}
document.addEventListener('DOMContentLoaded', function () {
  document.getElementById('greeting').textContent = greet('world');
});
