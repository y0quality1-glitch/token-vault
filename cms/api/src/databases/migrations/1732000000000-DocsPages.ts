import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Docs pages join the catalog as a third kind: the documentation site's content, reviewed,
 * signed and published like provider definitions and secret types, and served at
 * /catalog/v1/docs under their own signature context.
 */
export class DocsPages1732000000000 implements MigrationInterface {
  name = 'DocsPages1732000000000';

  async up(qr: QueryRunner): Promise<void> {
    await qr.query(`ALTER TABLE applications DROP CONSTRAINT IF EXISTS applications_kind_check`);
    await qr.query(`ALTER TABLE applications ADD CONSTRAINT applications_kind_check CHECK (kind IN ('provider', 'secret_type', 'docs_page'))`);
  }

  async down(qr: QueryRunner): Promise<void> {
    // Signatures are append-only, so pages that were ever published cannot be removed here.
    const [{ count }] = await qr.query(`SELECT count(*)::int AS count FROM applications WHERE kind = 'docs_page'`);
    if (count > 0) throw new Error(`${count} docs pages exist; archive them and keep this migration, or restore a backup`);
    await qr.query(`ALTER TABLE applications DROP CONSTRAINT IF EXISTS applications_kind_check`);
    await qr.query(`ALTER TABLE applications ADD CONSTRAINT applications_kind_check CHECK (kind IN ('provider', 'secret_type'))`);
  }
}
