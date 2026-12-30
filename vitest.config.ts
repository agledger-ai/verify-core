import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    // The first verification in a worker also runs the host's signature self-checks, which a shared runner can take seconds over.
    testTimeout: 20_000,
    include: ['src/__tests__/**/*.test.ts', 'tests/**/*.test.ts'],
  },
});
