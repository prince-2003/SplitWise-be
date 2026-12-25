import mongoose from "mongoose";
import { logger, serializeError } from "@/utils/logger";

const dbLogger = logger.child({ component: "db" });

const MAX_TRANSACTION_ATTEMPTS = 6;
const MAX_COMMIT_ATTEMPTS = 4;

/** The parts of a MongoDB error these checks read. */
type TxError = { hasErrorLabel?: (label: string) => boolean; errorLabels?: string[]; message?: string } | null | undefined;

const hasLabel = (error: unknown, label: string): boolean =>
  Boolean((error as TxError)?.hasErrorLabel?.(label) || (error as TxError)?.errorLabels?.includes?.(label));

/** Whole-transaction retry is safe: the transaction is known NOT to have committed. */
const isTransientTransactionError = (error: unknown): boolean =>
  hasLabel(error, "TransientTransactionError") || /Write conflict/i.test((error as TxError)?.message || "");

/** The commit outcome is unknown (it may have succeeded): only the commit may be retried. */
const isUnknownCommitResult = (error: unknown): boolean =>
  hasLabel(error, "UnknownTransactionCommitResult");

const backoff = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Commits with MongoDB's documented retry pattern: on `UnknownTransactionCommitResult`
 * re-issue ONLY `commitTransaction()` (commit is idempotent server-side), never the callback,
 * so a commit that actually succeeded is not applied twice.
 */
const commitWithRetry = async (session: mongoose.ClientSession): Promise<void> => {
  for (let commitAttempt = 1; ; commitAttempt++) {
    try {
      await session.commitTransaction();
      if (commitAttempt > 1) {
        dbLogger.info("db.transaction.commit_succeeded_after_retry", { commitAttempt });
      }
      return;
    } catch (error) {
      if (isUnknownCommitResult(error) && commitAttempt < MAX_COMMIT_ATTEMPTS) {
        dbLogger.warn("db.transaction.commit_retry", {
          commitAttempt,
          maxCommitAttempts: MAX_COMMIT_ATTEMPTS,
          error: serializeError(error),
        });
        await backoff(25 * commitAttempt);
        continue;
      }
      throw error;
    }
  }
};

/**
 * Runs an atomic MongoDB transaction (equivalent to the driver's `session.withTransaction`):
 * - `TransientTransactionError` / write conflicts (callback or commit) → retry the whole callback.
 * - `UnknownTransactionCommitResult` on commit → retry only the commit (bounded), never the callback.
 */
export const runInTransaction = async <T>(
  fn: (session: mongoose.ClientSession) => Promise<T>
): Promise<T> => {
  const maxAttempts = MAX_TRANSACTION_ATTEMPTS;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const session = await mongoose.startSession();
    session.startTransaction();
    let commitStarted = false;
    try {
      const result = await fn(session);
      commitStarted = true;
      await commitWithRetry(session);
      if (attempt > 1) {
        dbLogger.info("db.transaction.committed_after_retry", { attempt });
      }
      return result;
    } catch (error) {
      const unknownCommit = commitStarted && isUnknownCommitResult(error);
      // Never abort after an unknown commit outcome: the transaction may already be durable.
      if (!unknownCommit && session.inTransaction()) {
        await session.abortTransaction().catch((abortErr) => {
          dbLogger.warn("db.transaction.abort_failed", {
            attempt,
            error: serializeError(abortErr),
          });
        });
      }
      const isTransient = !unknownCommit && isTransientTransactionError(error);

      if (isTransient && attempt < maxAttempts) {
        dbLogger.warn("db.transaction.transient_retry", {
          attempt,
          maxAttempts,
          error: serializeError(error),
        });
        // Jitter: transactions that collided must not all retry at the same instant and collide again.
        await backoff(40 * attempt * (0.5 + Math.random()));
        continue;
      }

      dbLogger.error(
        unknownCommit ? "db.transaction.commit_result_unknown" : "db.transaction.aborted",
        {
          attempt,
          isTransient,
          error: serializeError(error),
        }
      );
      throw error;
    } finally {
      await session.endSession();
    }
  }
  throw new Error("Transaction failed after retries.");
};
