import React, { createContext, useContext, useEffect, useState } from 'react';

export type ThemeMode = 'dark' | 'soc-light';

interface ThemeContextValue {
  theme: ThemeMode;
  isSocLight: boolean;
  setTheme: (mode: ThemeMode) => void;
  toggleTheme: () => void;
}

const STORAGE_KEY = 'aegiscore-theme-mode';

const ThemeContext = createContext<ThemeContextValue>({
  theme: 'dark',
  isSocLight: false,
  setTheme: () => {},
  toggleTheme: () => {},
});

function getInitialTheme(): ThemeMode {
  if (typeof window === 'undefined') return 'dark';
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === 'soc-light' || saved === 'dark') return saved;
  } catch {
    // Ignore storage restriction in sandboxed iframes
  }
  return 'dark';
}

export const ThemeProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [theme, setThemeState] = useState<ThemeMode>(getInitialTheme);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'soc-light') {
      root.classList.add('soc-light');
      root.classList.remove('dark');
      root.setAttribute('data-theme', 'soc-light');
    } else {
      root.classList.remove('soc-light');
      root.classList.add('dark');
      root.setAttribute('data-theme', 'dark');
    }

    try {
      window.localStorage.setItem(STORAGE_KEY, theme);
    } catch {
      // Non-blocking
    }
  }, [theme]);

  const setTheme = (mode: ThemeMode) => setThemeState(mode);
  const toggleTheme = () => setThemeState((prev) => (prev === 'dark' ? 'soc-light' : 'dark'));

  return (
    <ThemeContext.Provider
      value={{
        theme,
        isSocLight: theme === 'soc-light',
        setTheme,
        toggleTheme,
      }}
    >
      {children}
    </ThemeContext.Provider>
  );
};

export function useTheme(): ThemeContextValue {
  return useContext(ThemeContext);
}
