import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import App from './App';
import { applyTheme, readThemePreference, resolveTheme, systemPrefersDark } from './lib/theme';
import './index.css';

applyTheme(resolveTheme(readThemePreference(window.localStorage), systemPrefersDark()));

const container = document.getElementById('root');
if (!container) throw new Error('index.html has no #root element');
createRoot(container).render(
  <StrictMode>
    <BrowserRouter>
      <App />
    </BrowserRouter>
  </StrictMode>,
);
