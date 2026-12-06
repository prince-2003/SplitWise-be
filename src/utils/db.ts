import mongoose from "mongoose";
import { logger, serializeError } from "@/utils/logger";

const dbLogger = logger.child({ component: "db" });

/**
 * Runs an atomic MongoDB transaction with retry on transient write conflicts / commit unknowns.
 */
export const runInTransaction = async <T>(
  fn: (session: mongoose.ClientSession) => Promise<T>
): Promise<T> => {
  const maxAttempts = 4;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const session = await mongoose.startSession();
    session.startTransaction();
    try {
      const result = await fn(session);
      await session.commitTransaction();
      if (attempt > 1) {
        dbLogger.info("db.transaction.committed_after_retry", { attempt });
      }
      return result;
    } catch (error: any) {
      if (session.inTransaction()) {
        await session.abortTransaction().catch((abortErr) => {
          dbLogger.warn("db.transaction.abort_failed", {
            attempt,
            error: serializeError(abortErr),
          });
        });
      }
      const isTransient =
        error?.hasErrorLabel?.("TransientTransactionError") ||
        error?.hasErrorLabel?.("UnknownTransactionCommitResult") ||
        error?.errorLabels?.includes?.("TransientTransactionError") ||
        error?.errorLabels?.includes?.("UnknownTransactionCommitResult") ||
        /Write conflict/i.test(error?.message || "");

      if (isTransient && attempt < maxAttempts) {
        dbLogger.warn("db.transaction.transient_retry", {
          attempt,
          maxAttempts,
          error: serializeError(error),
        });
        await new Promise((r) => setTimeout(r, 40 * attempt));
        continue;
      }

      dbLogger.error("db.transaction.aborted", {
        attempt,
        isTransient,
        error: serializeError(error),
      });
      throw error;
    } finally {
      await session.endSession();
    }
  }
  throw new Error("Transaction failed after retries.");
};
