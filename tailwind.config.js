import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/** @type {import('tailwindcss').Config} */
export default {
  content: [
    path.join(__dirname, 'src/**/*.{js,ts,jsx,tsx,html}'),
  ],
  theme: {
    extend: {
      colors: {
        cyber: {
          bg: '#090d16',
          surface: '#111827',
          panel: '#161f30',
          border: '#1f2d45',
          accent: '#38bdf8',
        },
      },
      fontFamily: {
        mono: [
          'ui-monospace',
          'SFMono-Regular',
          'Menlo',
          'Monaco',
          'Consolas',
          'Liberation Mono',
          'Courier New',
          'monospace',
        ],
      },
    },
  },
  plugins: [],
};
