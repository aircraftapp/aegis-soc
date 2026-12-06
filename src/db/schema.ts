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

// VMware NSX-T Distributed Firewall & NSX Advanced ATP/ALB Policy Store (PostgreSQL ACID Mirror)
export const nsxMicrosegPolicies = pgTable('nsx_microseg_policies', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  policyCode: text('policy_code').notNull().unique(),
  platformTier: text('platform_tier').notNull(),
  policyName: text('policy_name').notNull(),
  segmentScope: text('segment_scope').notNull(),
  enforcementAction: text('enforcement_action').notNull(),
  securityGroupTag: text('security_group_tag').notNull(),
  serviceProtocol: text('service_protocol').notNull(),
  status: text('status').notNull().default('DEPLOYED'),
  revisionNumber: integer('revision_number').notNull().default(1),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

// Threat Path Flow Lateral Attack Chain Snapshots (Confirmed Exfiltration vs Internal Probing)
export const threatChainSnapshots = pgTable('threat_chain_snapshots', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  chainCode: text('chain_code').notNull().unique(),
  threatCategory: text('threat_category').notNull(),
  entryNode: text('entry_node').notNull(),
  targetNode: text('target_node').notNull(),
  hopCount: integer('hop_count').notNull(),
  mitreSequence: text('mitre_sequence').notNull(),
  containmentState: text('containment_state').notNull().default('ACTIVE'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// Relational Infrastructure Asset Inventory for High-Throughput SQL Joins & GraphQL Queries
export const relationalAssets = pgTable('relational_assets', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  assetCode: text('asset_code').notNull().unique(),
  hostname: text('hostname').notNull(),
  ipAddress: text('ip_address').notNull(),
  assetTier: text('asset_tier').notNull(),
  osPlatform: text('os_platform').notNull(),
  criticality: text('criticality').notNull().default('HIGH'),
  ownerTeam: text('owner_team').notNull().default('SecOps Core'),
  vulnerabilityCount: integer('vulnerability_count').notNull().default(0),
  edrCoverage: boolean('edr_coverage').notNull().default(true),
  lastAuditedAt: timestamp('last_audited_at').defaultNow().notNull(),
});

// Red Team & DORA TLPT Adversary Simulation Exercise Runs
export const redTeamExercises = pgTable('red_team_exercises', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  exerciseCode: text('exercise_code').notNull().unique(),
  operationName: text('operation_name').notNull(),
  adversaryProfile: text('adversary_profile').notNull(),
  mitreTactics: text('mitre_tactics').notNull(),
  targetScope: text('target_scope').notNull(),
  executionMode: text('execution_mode').notNull().default('PURPLE_TEAM_VALIDATE'),
  detectionRatePct: integer('detection_rate_pct').notNull(),
  mttdSeconds: integer('mttd_seconds').notNull(),
  blockedSteps: integer('blocked_steps').notNull(),
  totalSteps: integer('total_steps').notNull(),
  status: text('status').notNull().default('COMPLETED'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const usersRelations = relations(users, ({ many }) => ({
  forensicLedgerEntries: many(forensicLedgerEntries),
  pitrRecoveryCheckpoints: many(pitrRecoveryCheckpoints),
  criticalSectorDrills: many(criticalSectorDrills),
  nsxMicrosegPolicies: many(nsxMicrosegPolicies),
  threatChainSnapshots: many(threatChainSnapshots),
  relationalAssets: many(relationalAssets),
  redTeamExercises: many(redTeamExercises),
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

export const nsxMicrosegPoliciesRelations = relations(nsxMicrosegPolicies, ({ one }) => ({
  author: one(users, {
    fields: [nsxMicrosegPolicies.userId],
    references: [users.id],
  }),
}));

export const threatChainSnapshotsRelations = relations(threatChainSnapshots, ({ one }) => ({
  author: one(users, {
    fields: [threatChainSnapshots.userId],
    references: [users.id],
  }),
}));

export const relationalAssetsRelations = relations(relationalAssets, ({ one }) => ({
  author: one(users, {
    fields: [relationalAssets.userId],
    references: [users.id],
  }),
}));

export const redTeamExercisesRelations = relations(redTeamExercises, ({ one }) => ({
  author: one(users, {
    fields: [redTeamExercises.userId],
    references: [users.id],
  }),
}));
