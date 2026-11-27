import { and, desc, eq, gt } from 'drizzle-orm';
import { db } from './index.ts';
import {
  criticalSectorDrills,
  forensicLedgerEntries,
  pitrRecoveryCheckpoints,
  users,
} from './schema.ts';

export async function getOrCreateSqlUser(uid: string, email: string, displayName?: string) {
  try {
    const safeName = (displayName || email.split('@')[0] || 'SOC Operator').slice(0, 120);
    const result = await db
      .insert(users)
      .values({
        uid,
        email,
        displayName: safeName,
      })
      .onConflictDoUpdate({
        target: users.uid,
        set: {
          email,
          displayName: safeName,
        },
      })
      .returning();

    return result[0];
  } catch (error) {
    console.error('Failed to upsert SQL user:', error);
    throw new Error('Unable to synchronize operator account.', { cause: error });
  }
}

export async function listUserForensicLedger(uid: string) {
  try {
    return await db
      .select({
        id: forensicLedgerEntries.id,
        entryCode: forensicLedgerEntries.entryCode,
        incidentId: forensicLedgerEntries.incidentId,
        sectorCode: forensicLedgerEntries.sectorCode,
        actionType: forensicLedgerEntries.actionType,
        summary: forensicLedgerEntries.summary,
        sha256Digest: forensicLedgerEntries.sha256Digest,
        ed25519Signature: forensicLedgerEntries.ed25519Signature,
        isRolledBack: forensicLedgerEntries.isRolledBack,
        createdAt: forensicLedgerEntries.createdAt,
      })
      .from(forensicLedgerEntries)
      .innerJoin(users, eq(forensicLedgerEntries.userId, users.id))
      .where(eq(users.uid, uid))
      .orderBy(desc(forensicLedgerEntries.id))
      .limit(50);
  } catch (error) {
    console.error('Failed to list forensic ledger entries:', error);
    throw new Error('Unable to retrieve transactional ledger records.', { cause: error });
  }
}

export async function insertForensicLedgerEntry(input: {
  uid: string;
  email: string;
  displayName?: string;
  entryCode: string;
  incidentId: string;
  sectorCode: string;
  actionType: string;
  summary: string;
  sha256Digest: string;
  ed25519Signature: string;
}) {
  try {
    const userRow = await getOrCreateSqlUser(input.uid, input.email, input.displayName);
    return await db.transaction(async (tx) => {
      const inserted = await tx
        .insert(forensicLedgerEntries)
        .values({
          userId: userRow.id,
          entryCode: input.entryCode,
          incidentId: input.incidentId,
          sectorCode: input.sectorCode,
          actionType: input.actionType,
          summary: input.summary,
          sha256Digest: input.sha256Digest,
          ed25519Signature: input.ed25519Signature,
          isRolledBack: false,
        })
        .returning();
      return inserted[0];
    });
  } catch (error) {
    console.error('Failed to insert transactional forensic ledger entry:', error);
    throw new Error('Transactional ledger write failed and was rolled back.', { cause: error });
  }
}

export async function listUserCheckpoints(uid: string) {
  try {
    return await db
      .select({
        id: pitrRecoveryCheckpoints.id,
        checkpointLabel: pitrRecoveryCheckpoints.checkpointLabel,
        ledgerWatermarkId: pitrRecoveryCheckpoints.ledgerWatermarkId,
        walSequenceHash: pitrRecoveryCheckpoints.walSequenceHash,
        notes: pitrRecoveryCheckpoints.notes,
        createdAt: pitrRecoveryCheckpoints.createdAt,
      })
      .from(pitrRecoveryCheckpoints)
      .innerJoin(users, eq(pitrRecoveryCheckpoints.userId, users.id))
      .where(eq(users.uid, uid))
      .orderBy(desc(pitrRecoveryCheckpoints.id))
      .limit(20);
  } catch (error) {
    console.error('Failed to list PITR checkpoints:', error);
    throw new Error('Unable to load recovery checkpoints.', { cause: error });
  }
}

export async function createUserCheckpoint(input: {
  uid: string;
  email: string;
  displayName?: string;
  checkpointLabel: string;
  walSequenceHash: string;
  notes: string;
}) {
  try {
    const userRow = await getOrCreateSqlUser(input.uid, input.email, input.displayName);
    return await db.transaction(async (tx) => {
      const latest = await tx
        .select({ id: forensicLedgerEntries.id })
        .from(forensicLedgerEntries)
        .where(
          and(
            eq(forensicLedgerEntries.userId, userRow.id),
            eq(forensicLedgerEntries.isRolledBack, false)
          )
        )
        .orderBy(desc(forensicLedgerEntries.id))
        .limit(1);

      const watermarkId = latest[0]?.id ?? 0;

      const created = await tx
        .insert(pitrRecoveryCheckpoints)
        .values({
          userId: userRow.id,
          checkpointLabel: input.checkpointLabel,
          ledgerWatermarkId: watermarkId,
          walSequenceHash: input.walSequenceHash,
          notes: input.notes,
        })
        .returning();

      return created[0];
    });
  } catch (error) {
    console.error('Failed to create recovery checkpoint:', error);
    throw new Error('Unable to create recovery checkpoint.', { cause: error });
  }
}

export async function rollbackUserLedgerToCheckpoint(uid: string, checkpointId: number) {
  try {
    return await db.transaction(async (tx) => {
      const userRows = await tx.select().from(users).where(eq(users.uid, uid)).limit(1);
      if (userRows.length === 0) {
        throw new Error('Operator record not found.');
      }
      const userRow = userRows[0];

      const cpRows = await tx
        .select()
        .from(pitrRecoveryCheckpoints)
        .where(
          and(
            eq(pitrRecoveryCheckpoints.id, checkpointId),
            eq(pitrRecoveryCheckpoints.userId, userRow.id)
          )
        )
        .limit(1);

      if (cpRows.length === 0) {
        throw new Error('Recovery checkpoint not found for this operator.');
      }
      const cp = cpRows[0];

      const reverted = await tx
        .update(forensicLedgerEntries)
        .set({ isRolledBack: true })
        .where(
          and(
            eq(forensicLedgerEntries.userId, userRow.id),
            gt(forensicLedgerEntries.id, cp.ledgerWatermarkId),
            eq(forensicLedgerEntries.isRolledBack, false)
          )
        )
        .returning({ id: forensicLedgerEntries.id });

      return {
        checkpointId: cp.id,
        checkpointLabel: cp.checkpointLabel,
        watermarkId: cp.ledgerWatermarkId,
        revertedCount: reverted.length,
      };
    });
  } catch (error) {
    console.error('Failed to execute ACID rollback to checkpoint:', error);
    throw new Error('Transactional rollback could not be completed.', { cause: error });
  }
}

export async function listUserSectorDrills(uid: string) {
  try {
    return await db
      .select({
        id: criticalSectorDrills.id,
        drillCode: criticalSectorDrills.drillCode,
        sectorCode: criticalSectorDrills.sectorCode,
        sectorName: criticalSectorDrills.sectorName,
        crisisScenario: criticalSectorDrills.crisisScenario,
        containmentRtoSeconds: criticalSectorDrills.containmentRtoSeconds,
        acidRollbackVerified: criticalSectorDrills.acidRollbackVerified,
        containmentAction: criticalSectorDrills.containmentAction,
        createdAt: criticalSectorDrills.createdAt,
      })
      .from(criticalSectorDrills)
      .innerJoin(users, eq(criticalSectorDrills.userId, users.id))
      .where(eq(users.uid, uid))
      .orderBy(desc(criticalSectorDrills.id))
      .limit(30);
  } catch (error) {
    console.error('Failed to list critical sector drills:', error);
    throw new Error('Unable to load sector resilience drills.', { cause: error });
  }
}

export async function recordUserSectorDrill(input: {
  uid: string;
  email: string;
  displayName?: string;
  drillCode: string;
  sectorCode: string;
  sectorName: string;
  crisisScenario: string;
  containmentRtoSeconds: number;
  acidRollbackVerified: boolean;
  containmentAction: string;
}) {
  try {
    const userRow = await getOrCreateSqlUser(input.uid, input.email, input.displayName);
    return await db.transaction(async (tx) => {
      const created = await tx
        .insert(criticalSectorDrills)
        .values({
          userId: userRow.id,
          drillCode: input.drillCode,
          sectorCode: input.sectorCode,
          sectorName: input.sectorName,
          crisisScenario: input.crisisScenario,
          containmentRtoSeconds: input.containmentRtoSeconds,
          acidRollbackVerified: input.acidRollbackVerified,
          containmentAction: input.containmentAction,
        })
        .returning();
      return created[0];
    });
  } catch (error) {
    console.error('Failed to record critical sector drill:', error);
    throw new Error('Unable to persist critical infrastructure resilience drill.', { cause: error });
  }
}
