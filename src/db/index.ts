import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import * as schema from './schema.ts';

declare global {
  var _postgresPool: Pool | undefined;
}

const TRANSIENT_IDLE_ERROR_CODES = new Set([
  'ECONNRESET',
  'ETIMEDOUT',
  'EPIPE',
  '57P01', // admin_shutdown (e.g., Cloud SQL scale-to-zero)
  '57P02', // crash_shutdown
  '57P03', // cannot_connect_now
  '08006', // connection_failure
]);

const isTransientIdleDisconnect = (err: Error & { code?: string }): boolean => {
  if (err.code && TRANSIENT_IDLE_ERROR_CODES.has(err.code)) {
    return true;
  }
  const msg = err.message || '';
  return (
    msg.includes('Connection terminated unexpectedly') ||
    msg.includes('Client has encountered a connection error') ||
    msg.includes('terminating connection due to administrator command')
  );
};

export const createPool = () => {
  if (!global._postgresPool) {
    global._postgresPool = new Pool({
      host: process.env.SQL_HOST,
      user: process.env.SQL_USER,
      password: process.env.SQL_PASSWORD,
      database: process.env.SQL_DB_NAME,
      max: 10,
      idleTimeoutMillis: 10000,
      connectionTimeoutMillis: 15000,
      keepAlive: true,
      keepAliveInitialDelayMillis: 5000,
      allowExitOnIdle: true,
    });

    global._postgresPool.on('error', (err: Error & { code?: string }) => {
      if (isTransientIdleDisconnect(err)) {
        // pg.Pool automatically removes the terminated idle client and reconnects on next query
        console.warn(`[SQL Pool] Idle client disconnected (${err.code || err.message}); pool will reconnect on demand.`);
        return;
      }
      console.warn(`[SQL Pool] Non-fatal idle client error (${err.code || 'UNKNOWN'}): ${err.message}`);
    });
  }
  return global._postgresPool;
};

const pool = createPool();

export const db = drizzle(pool, { schema });
