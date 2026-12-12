// drizzle-kit config for the D1 (SQLite) schema. The app's Postgres config stays drizzle.config.ts.
//   npx drizzle-kit generate --config drizzle.d1.config.ts
import { defineConfig } from 'drizzle-kit'

export default defineConfig({
  schema: './src/db/schema.d1.ts',
  out: './drizzle-d1',
  dialect: 'sqlite',
})
