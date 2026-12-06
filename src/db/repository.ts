import { and, desc, eq, gt } from 'drizzle-orm';
import { db } from './index.ts';
import {
  criticalSectorDrills,
  forensicLedgerEntries,
  nsxMicrosegPolicies,
  pitrRecoveryCheckpoints,
  redTeamExercises,
  relationalAssets,
  threatChainSnapshots,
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

export async function listUserNsxPolicies(uid: string) {
  try {
    return await db
      .select({
        id: nsxMicrosegPolicies.id,
        policyCode: nsxMicrosegPolicies.policyCode,
        platformTier: nsxMicrosegPolicies.platformTier,
        policyName: nsxMicrosegPolicies.policyName,
        segmentScope: nsxMicrosegPolicies.segmentScope,
        enforcementAction: nsxMicrosegPolicies.enforcementAction,
        securityGroupTag: nsxMicrosegPolicies.securityGroupTag,
        serviceProtocol: nsxMicrosegPolicies.serviceProtocol,
        status: nsxMicrosegPolicies.status,
        revisionNumber: nsxMicrosegPolicies.revisionNumber,
        createdAt: nsxMicrosegPolicies.createdAt,
        updatedAt: nsxMicrosegPolicies.updatedAt,
      })
      .from(nsxMicrosegPolicies)
      .innerJoin(users, eq(nsxMicrosegPolicies.userId, users.id))
      .where(eq(users.uid, uid))
      .orderBy(desc(nsxMicrosegPolicies.updatedAt))
      .limit(40);
  } catch (error) {
    console.error('Failed to list NSX policies:', error);
    throw new Error('Unable to load NSX-T and NSX Advanced policies.', { cause: error });
  }
}

export async function upsertUserNsxPolicy(input: {
  uid: string;
  email: string;
  displayName?: string;
  policyCode: string;
  platformTier: string;
  policyName: string;
  segmentScope: string;
  enforcementAction: string;
  securityGroupTag: string;
  serviceProtocol: string;
  status: string;
  revisionNumber: number;
}) {
  try {
    const userRow = await getOrCreateSqlUser(input.uid, input.email, input.displayName);
    return await db.transaction(async (tx) => {
      const saved = await tx
        .insert(nsxMicrosegPolicies)
        .values({
          userId: userRow.id,
          policyCode: input.policyCode,
          platformTier: input.platformTier,
          policyName: input.policyName,
          segmentScope: input.segmentScope,
          enforcementAction: input.enforcementAction,
          securityGroupTag: input.securityGroupTag,
          serviceProtocol: input.serviceProtocol,
          status: input.status,
          revisionNumber: input.revisionNumber,
        })
        .onConflictDoUpdate({
          target: nsxMicrosegPolicies.policyCode,
          set: {
            enforcementAction: input.enforcementAction,
            segmentScope: input.segmentScope,
            status: input.status,
            revisionNumber: input.revisionNumber,
            updatedAt: new Date(),
          },
        })
        .returning();
      return saved[0];
    });
  } catch (error) {
    console.error('Failed to upsert NSX policy:', error);
    throw new Error('Unable to persist NSX policy revision.', { cause: error });
  }
}

export async function listUserThreatChainSnapshots(uid: string) {
  try {
    return await db
      .select({
        id: threatChainSnapshots.id,
        chainCode: threatChainSnapshots.chainCode,
        threatCategory: threatChainSnapshots.threatCategory,
        entryNode: threatChainSnapshots.entryNode,
        targetNode: threatChainSnapshots.targetNode,
        hopCount: threatChainSnapshots.hopCount,
        mitreSequence: threatChainSnapshots.mitreSequence,
        containmentState: threatChainSnapshots.containmentState,
        createdAt: threatChainSnapshots.createdAt,
      })
      .from(threatChainSnapshots)
      .innerJoin(users, eq(threatChainSnapshots.userId, users.id))
      .where(eq(users.uid, uid))
      .orderBy(desc(threatChainSnapshots.id))
      .limit(30);
  } catch (error) {
    console.error('Failed to list threat chain snapshots:', error);
    throw new Error('Unable to retrieve lateral threat chain snapshots.', { cause: error });
  }
}

export async function recordUserThreatChainSnapshot(input: {
  uid: string;
  email: string;
  displayName?: string;
  chainCode: string;
  threatCategory: string;
  entryNode: string;
  targetNode: string;
  hopCount: number;
  mitreSequence: string;
  containmentState: string;
}) {
  try {
    const userRow = await getOrCreateSqlUser(input.uid, input.email, input.displayName);
    return await db.transaction(async (tx) => {
      const inserted = await tx
        .insert(threatChainSnapshots)
        .values({
          userId: userRow.id,
          chainCode: input.chainCode,
          threatCategory: input.threatCategory,
          entryNode: input.entryNode,
          targetNode: input.targetNode,
          hopCount: input.hopCount,
          mitreSequence: input.mitreSequence,
          containmentState: input.containmentState,
        })
        .returning();
      return inserted[0];
    });
  } catch (error) {
    console.error('Failed to record threat chain snapshot:', error);
    throw new Error('Unable to archive lateral threat chain snapshot.', { cause: error });
  }
}

export async function listUserRelationalAssets(uid: string) {
  try {
    return await db
      .select({
        id: relationalAssets.id,
        assetCode: relationalAssets.assetCode,
        hostname: relationalAssets.hostname,
        ipAddress: relationalAssets.ipAddress,
        assetTier: relationalAssets.assetTier,
        osPlatform: relationalAssets.osPlatform,
        criticality: relationalAssets.criticality,
        ownerTeam: relationalAssets.ownerTeam,
        vulnerabilityCount: relationalAssets.vulnerabilityCount,
        edrCoverage: relationalAssets.edrCoverage,
        lastAuditedAt: relationalAssets.lastAuditedAt,
      })
      .from(relationalAssets)
      .innerJoin(users, eq(relationalAssets.userId, users.id))
      .where(eq(users.uid, uid))
      .orderBy(desc(relationalAssets.vulnerabilityCount), desc(relationalAssets.id))
      .limit(50);
  } catch (error) {
    console.error('Failed to list relational assets:', error);
    throw new Error('Unable to query relational asset inventory.', { cause: error });
  }
}

export async function upsertUserRelationalAsset(input: {
  uid: string;
  email: string;
  displayName?: string;
  assetCode: string;
  hostname: string;
  ipAddress: string;
  assetTier: string;
  osPlatform: string;
  criticality: string;
  ownerTeam: string;
  vulnerabilityCount: number;
  edrCoverage: boolean;
}) {
  try {
    const userRow = await getOrCreateSqlUser(input.uid, input.email, input.displayName);
    return await db.transaction(async (tx) => {
      const saved = await tx
        .insert(relationalAssets)
        .values({
          userId: userRow.id,
          assetCode: input.assetCode,
          hostname: input.hostname,
          ipAddress: input.ipAddress,
          assetTier: input.assetTier,
          osPlatform: input.osPlatform,
          criticality: input.criticality,
          ownerTeam: input.ownerTeam,
          vulnerabilityCount: input.vulnerabilityCount,
          edrCoverage: input.edrCoverage,
        })
        .onConflictDoUpdate({
          target: relationalAssets.assetCode,
          set: {
            criticality: input.criticality,
            vulnerabilityCount: input.vulnerabilityCount,
            edrCoverage: input.edrCoverage,
            lastAuditedAt: new Date(),
          },
        })
        .returning();
      return saved[0];
    });
  } catch (error) {
    console.error('Failed to upsert relational asset:', error);
    throw new Error('Unable to register relational infrastructure asset.', { cause: error });
  }
}

export async function listUserRedTeamExercises(uid: string) {
  try {
    return await db
      .select({
        id: redTeamExercises.id,
        exerciseCode: redTeamExercises.exerciseCode,
        operationName: redTeamExercises.operationName,
        adversaryProfile: redTeamExercises.adversaryProfile,
        mitreTactics: redTeamExercises.mitreTactics,
        targetScope: redTeamExercises.targetScope,
        executionMode: redTeamExercises.executionMode,
        detectionRatePct: redTeamExercises.detectionRatePct,
        mttdSeconds: redTeamExercises.mttdSeconds,
        blockedSteps: redTeamExercises.blockedSteps,
        totalSteps: redTeamExercises.totalSteps,
        status: redTeamExercises.status,
        createdAt: redTeamExercises.createdAt,
      })
      .from(redTeamExercises)
      .innerJoin(users, eq(redTeamExercises.userId, users.id))
      .where(eq(users.uid, uid))
      .orderBy(desc(redTeamExercises.id))
      .limit(30);
  } catch (error) {
    console.error('Failed to list Red Team exercises:', error);
    throw new Error('Unable to load Red Team simulation runs.', { cause: error });
  }
}

export async function recordUserRedTeamExercise(input: {
  uid: string;
  email: string;
  displayName?: string;
  exerciseCode: string;
  operationName: string;
  adversaryProfile: string;
  mitreTactics: string;
  targetScope: string;
  executionMode: string;
  detectionRatePct: number;
  mttdSeconds: number;
  blockedSteps: number;
  totalSteps: number;
  status: string;
}) {
  try {
    const userRow = await getOrCreateSqlUser(input.uid, input.email, input.displayName);
    return await db.transaction(async (tx) => {
      const inserted = await tx
        .insert(redTeamExercises)
        .values({
          userId: userRow.id,
          exerciseCode: input.exerciseCode,
          operationName: input.operationName,
          adversaryProfile: input.adversaryProfile,
          mitreTactics: input.mitreTactics,
          targetScope: input.targetScope,
          executionMode: input.executionMode,
          detectionRatePct: input.detectionRatePct,
          mttdSeconds: input.mttdSeconds,
          blockedSteps: input.blockedSteps,
          totalSteps: input.totalSteps,
          status: input.status,
        })
        .returning();
      return inserted[0];
    });
  } catch (error) {
    console.error('Failed to record Red Team exercise:', error);
    throw new Error('Unable to persist Red Team exercise report.', { cause: error });
  }
}
