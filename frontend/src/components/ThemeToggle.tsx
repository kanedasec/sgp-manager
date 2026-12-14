import { Moon, Sun } from 'lucide-react'
import { useState } from 'react'

type Theme = 'light' | 'dark'

const storageKey = 'sgp-color-theme'

function currentTheme(): Theme {
  return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light'
}

export default function ThemeToggle() {
  const [theme, setTheme] = useState<Theme>(currentTheme)
  const isDark = theme === 'dark'

  const toggleTheme = () => {
    const nextTheme: Theme = isDark ? 'light' : 'dark'
    document.documentElement.dataset.theme = nextTheme
    document.querySelector<HTMLMetaElement>('meta[name="theme-color"]')?.setAttribute(
      'content',
      nextTheme === 'dark' ? '#160d13' : '#f7f8fb',
    )
    try {
      window.localStorage.setItem(storageKey, nextTheme)
    } catch (_) {
      // The selected theme still applies when browser storage is unavailable.
    }
    setTheme(nextTheme)
  }

  return <button
    type="button"
    className="theme-toggle"
    onClick={toggleTheme}
    aria-label={`Switch to ${isDark ? 'light' : 'dark'} mode`}
    aria-pressed={isDark}
    title={`Switch to ${isDark ? 'light' : 'dark'} mode`}
  >
    <span className="theme-toggle-icon" aria-hidden="true">{isDark ? <Sun size={16} /> : <Moon size={16} />}</span>
    <span>{isDark ? 'Light' : 'Dark'}</span>
  </button>
}
