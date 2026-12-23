import type { Request, Response, NextFunction } from 'express';
import type { DecodedIdToken } from 'firebase-admin/auth';
import { adminAuth } from '../lib/firebase-admin.ts';
import {
  evaluateAccessDecision,
  type AbacEnvironmentAttributes,
  type AbacResourceAttributes,
  type AbacSubjectAttributes,
  type AccessDecisionResult,
  type RbacPermission,
  type RbacRoleId,
  RBAC_ROLES,
} from '../lib/accessControl.ts';

const BOOTSTRAP_ADMIN_EMAIL = 'umoorjani.msv@gmail.com';

export interface AuthRequest extends Request {
  user?: DecodedIdToken;
  accessSubject?: AbacSubjectAttributes;
  accessDecision?: AccessDecisionResult;
}

/**
 * Derives authoritative server-side RBAC + ABAC subject attributes strictly
 * from the verified Firebase ID token (never trusting client-supplied role claims).
 */
export function buildServerSubjectFromToken(decoded: DecodedIdToken): AbacSubjectAttributes {
  const isVerifiedAdmin = Boolean(
    decoded.email_verified && decoded.email === BOOTSTRAP_ADMIN_EMAIL
  );
  const role: RbacRoleId = isVerifiedAdmin ? 'SUPER_ADMIN' : 'SOC_LEAD';
  const roleDef = RBAC_ROLES[role];

  return {
    uid: decoded.uid,
    email: decoded.email ?? 'unknown@aegiscore.eu',
    displayName: decoded.name ?? decoded.email?.split('@')[0] ?? 'Verified Operator',
    role,
    tenantId: isVerifiedAdmin ? 'ALL' : 'TENANT-EU-BANK-01',
    clearanceLevel: roleDef.defaultClearance,
    securityZones: [...roleDef.defaultZones],
    department: roleDef.defaultDepartment,
    mfaVerified: Boolean(decoded.email_verified),
    deviceTrustScore: decoded.email_verified ? 95 : 40,
  };
}

export const requireAuth = async (
  req: AuthRequest,
  res: Response,
  next: NextFunction
) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Unauthorized: Missing bearer token' });
  }

  const token = authHeader.split('Bearer ')[1];
  try {
    const decodedToken = await adminAuth.verifyIdToken(token);
    req.user = decodedToken;
    req.accessSubject = buildServerSubjectFromToken(decodedToken);
    next();
  } catch (error) {
    console.error('Error verifying Firebase ID token:', error);
    return res.status(401).json({ error: 'Unauthorized: Invalid token' });
  }
};

/**
 * Server-side hybrid RBAC + ABAC enforcement middleware.
 * Must be placed after `requireAuth`.
 */
export function requireRbacAbac(
  action: RbacPermission,
  resourceSpec: Partial<AbacResourceAttributes>
) {
  return (req: AuthRequest, res: Response, next: NextFunction) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Unauthorized: Authentication required' });
    }

    const subject = req.accessSubject ?? buildServerSubjectFromToken(req.user);
    const resource: AbacResourceAttributes = {
      resourceType: resourceSpec.resourceType ?? 'firewall',
      resourceId: resourceSpec.resourceId,
      tenantId: resourceSpec.tenantId ?? 'ALL',
      securityZone: resourceSpec.securityZone ?? 'GLOBAL',
      classification: resourceSpec.classification ?? 'CONFIDENTIAL',
      criticality: resourceSpec.criticality ?? 'HIGH',
    };

    const environment: AbacEnvironmentAttributes = {
      utcHour: new Date().getUTCHours(),
      geoRegion: 'EU_SOVEREIGN',
      infoconLevel: 3,
      vpnPosture: 'PQC_WIREGUARD',
      maintenanceWindowOpen: true,
    };

    const decision = evaluateAccessDecision({
      subject,
      action,
      resource,
      environment,
    });

    req.accessDecision = decision;

    if (decision.decision !== 'ALLOW') {
      return res.status(403).json({
        error: 'Forbidden by RBAC/ABAC Policy Decision Point',
        decision: decision.decision,
        reason: decision.reason,
        matchedDenyPolicies: decision.matchedDenyPolicies,
        role: subject.role,
        action,
      });
    }

    next();
  };
}
