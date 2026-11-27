import { relations } from 'drizzle-orm';
import {
  boolean,
  integer,
  pgTable,
  serial,
  text,
  timestamp,
} from 'drizzle-orm/pg-core';

// Authenticated SOC Operators (keyed by Firebase Auth UID)
export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  email: text('email').notNull(),
  displayName: text('display_name').notNull().default('SOC Operator'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// Transactional ACID Forensic & Incident Ledger (supports savepoint rollback & PITR verification)
export const forensicLedgerEntries = pgTable('forensic_ledger_entries', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  entryCode: text('entry_code').notNull().unique(),
  incidentId: text('incident_id').notNull(),
  sectorCode: text('sector_code').notNull(),
  actionType: text('action_type').notNull(),
  summary: text('summary').notNull(),
  sha256Digest: text('sha256_digest').notNull(),
  ed25519Signature: text('ed25519_signature').notNull(),
  isRolledBack: boolean('is_rolled_back').notNull().default(false),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// Point-in-Time Recovery (PITR) Checkpoints for Cyberattack Rollback Drills
export const pitrRecoveryCheckpoints = pgTable('pitr_recovery_checkpoints', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  checkpointLabel: text('checkpoint_label').notNull(),
  ledgerWatermarkId: integer('ledger_watermark_id').notNull(),
  walSequenceHash: text('wal_sequence_hash').notNull(),
  notes: text('notes').notNull().default(''),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// Military-Grade Critical Infrastructure Crisis Response Drills
export const criticalSectorDrills = pgTable('critical_sector_drills', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  drillCode: text('drill_code').notNull().unique(),
  sectorCode: text('sector_code').notNull(),
  sectorName: text('sector_name').notNull(),
  crisisScenario: text('crisis_scenario').notNull(),
  containmentRtoSeconds: integer('containment_rto_seconds').notNull(),
  acidRollbackVerified: boolean('acid_rollback_verified').notNull().default(true),
  containmentAction: text('containment_action').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const usersRelations = relations(users, ({ many }) => ({
  forensicLedgerEntries: many(forensicLedgerEntries),
  pitrRecoveryCheckpoints: many(pitrRecoveryCheckpoints),
  criticalSectorDrills: many(criticalSectorDrills),
}));

export const forensicLedgerEntriesRelations = relations(forensicLedgerEntries, ({ one }) => ({
  author: one(users, {
    fields: [forensicLedgerEntries.userId],
    references: [users.id],
  }),
}));

export const pitrRecoveryCheckpointsRelations = relations(pitrRecoveryCheckpoints, ({ one }) => ({
  author: one(users, {
    fields: [pitrRecoveryCheckpoints.userId],
    references: [users.id],
  }),
}));

export const criticalSectorDrillsRelations = relations(criticalSectorDrills, ({ one }) => ({
  author: one(users, {
    fields: [criticalSectorDrills.userId],
    references: [users.id],
  }),
}));
