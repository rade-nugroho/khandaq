import {defineTheme} from '@astryxdesign/core/theme';
import {neutralTheme} from '@astryxdesign/theme-neutral';

const HURUF = 'ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif';
const GRADASI = 'linear-gradient(180deg, #0a1413 0%, #0c2f2c 55%, #115e59 100%)';

/**
 * Astryx's neutral theme in teal, black, white and gray: teal is good or
 * chosen, black asks for attention, gray is quiet. Red is left for failures.
 */
export const tema = defineTheme({
  name: 'khandaq',
  extends: neutralTheme,
  tokens: {
    '--font-family-body': HURUF,
    '--font-family-heading': HURUF,
    '--color-background-body': ['#ffffff', '#1b1b1b'],
    '--color-accent': ['#0f766e', '#2dd4bf'],
    '--color-accent-muted': ['#e6f5f3', '#2dd4bf29'],
    '--color-text-accent': ['#0f766e', '#5eead4'],
    '--color-icon-accent': ['#0f766e', '#5eead4'],
    '--color-success': ['#0f766e', '#2dd4bf'],
    '--color-success-muted': ['#e6f5f3', '#2dd4bf29'],
    '--color-on-success-muted': ['#134e4a', '#99f6e4'],
    '--color-warning': ['#18181b', '#fafafa'],
    '--color-on-warning': ['#fafafa', '#18181b'],
    '--color-warning-muted': ['#18181b', '#fafafa'],
    '--color-on-warning-muted': ['#fafafa', '#18181b'],
    '--color-info': ['#0f766e', '#2dd4bf'],
    '--color-text-info': ['#0f766e', '#5eead4'],
    '--color-info-muted': ['#e6f5f3', '#2dd4bf29'],
    '--color-on-info-muted': ['#134e4a', '#99f6e4'],
  },
  components: {
    'side-nav': {base: {background: GRADASI}},
    'mobile-nav-drawer': {base: {background: GRADASI}},
    'side-nav-item': {selected: {backgroundColor: '#2dd4bf2e'}},
    'status-dot': {'variant:warning': {backgroundColor: 'light-dark(#18181b, #fafafa)'}, 'variant:success': {backgroundColor: 'light-dark(#0f766e, #2dd4bf)'}},
    button: {'variant:destructive': {backgroundColor: 'light-dark(#18181b, #fafafa)', color: 'light-dark(#fafafa, #18181b)'}},
  },
});
