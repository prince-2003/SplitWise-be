import js from '@eslint/js';
import tseslint from 'typescript-eslint';
import globals from 'globals';

export default tseslint.config(
  { ignores: ['dist/', 'node_modules/', '.github/modernize/'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    languageOptions: { globals: { ...globals.node } },
    rules: {
      // `src` errors on `any` (below); elsewhere it warns, and `npm run lint` allows no warnings.
      '@typescript-eslint/no-explicit-any': 'warn',
      '@typescript-eslint/no-unused-vars': [
        'error',
        { argsIgnorePattern: '^_', varsIgnorePattern: '^_' },
      ],
      eqeqeq: ['error', 'always', { null: 'ignore' }],
      'no-console': 'warn',
    },
  },
  // Command-line tools: printing is their output.
  { files: ['src/scripts/**'], rules: { 'no-console': 'off' } },
  {
    files: ['scripts/**', 'tests/**'],
    rules: {
      'no-console': 'off',
      // Tests stand in for database objects; typing those fakes costs more than it catches.
      '@typescript-eslint/no-explicit-any': 'off',
      // Tests re-require modules after mocking and alias `this` inside in-memory model stubs.
      '@typescript-eslint/no-require-imports': 'off',
      '@typescript-eslint/no-this-alias': 'off',
    },
  },
  {
    // Folders already cleaned of `any` stay clean.
    files: ['src/**'],
    rules: { '@typescript-eslint/no-explicit-any': 'error' },
  }
);
