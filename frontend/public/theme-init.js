(function () {
  var storageKey = 'sgp-color-theme'
  var storedTheme = null

  try {
    storedTheme = window.localStorage.getItem(storageKey)
  } catch (_) {
    storedTheme = null
  }

  var theme = storedTheme === 'dark' || storedTheme === 'light' ? storedTheme : 'light'
  document.documentElement.dataset.theme = theme
})()
