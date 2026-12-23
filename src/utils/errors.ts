import { Response } from 'express';
import { logger, redactLogText, serializeError } from '@/utils/logger';

export class AppError extends Error {
  statusCode: number;
  details?: Record<string, unknown>;

  constructor(message: string, statusCode: number, details?: Record<string, unknown>) {
    super(message);
    this.name = new.target.name;
    this.statusCode = statusCode;
    this.details = details;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class BadRequestError extends AppError {
  constructor(message: string, details?: Record<string, unknown>) {
    super(message, 400, details);
  }
}

export class UnauthorizedError extends AppError {
  constructor(message: string, details?: Record<string, unknown>) {
    super(message, 401, details);
  }
}

export class ForbiddenError extends AppError {
  constructor(message: string, details?: Record<string, unknown>) {
    super(message, 403, details);
  }
}

export class NotFoundError extends AppError {
  constructor(message: string, details?: Record<string, unknown>) {
    super(message, 404, details);
  }
}

export class ConflictError extends AppError {
  constructor(message: string, details?: Record<string, unknown>) {
    super(message, 409, details);
  }
}

export class TooManyRequestsError extends AppError {
  constructor(message: string, details?: Record<string, unknown>) {
    super(message, 429, details);
  }
}

export const sendErrorResponse = (res: Response, error: unknown): Response => {
  if (typeof res.locals?.releaseIdempotencyLock === 'function') {
    void res.locals.releaseIdempotencyLock();
  }
  if (error instanceof AppError) {
    logger.warn('http.app_error', {
      statusCode: error.statusCode,
      errorName: error.name,
      message: error.message,
      ...(error.details ? { details: error.details } : {}),
    });
    return res.status(error.statusCode).json({
      message: error.message,
      ...(error.details || {}),
    });
  }
  const anyErr = error as { name?: string; type?: string; status?: number; statusCode?: number; message?: string };
  if (
    anyErr &&
    (anyErr.name === 'PayloadTooLargeError' ||
      anyErr.type === 'entity.too.large' ||
      anyErr.status === 413 ||
      anyErr.statusCode === 413)
  ) {
    logger.warn('http.payload_too_large', {
      message: anyErr.message,
    });
    return res.status(413).json({ message: 'Request payload is too large.' });
  }
  if (
    error instanceof SyntaxError &&
    (anyErr?.status === 400 ||
      anyErr?.statusCode === 400 ||
      anyErr?.type === 'entity.parse.failed' ||
      'body' in anyErr)
  ) {
    logger.warn('http.malformed_json', {
      message: redactLogText(error.message),
    });
    return res.status(400).json({ message: 'Malformed JSON request body.' });
  }
  if (error instanceof Error && error.name === 'CastError') {
    logger.warn('http.cast_error', {
      message: redactLogText(error.message),
    });
    return res.status(400).json({ message: 'Invalid identifier format.' });
  }
  if (error instanceof Error && error.name === 'ValidationError') {
    // Mongoose ValidationError text includes schema paths and submitted values; keep it in logs
    // (redacted) and send a generic message. Zod failures are handled by validateBody instead.
    logger.warn('http.validation_error', {
      message: redactLogText(error.message),
    });
    return res.status(400).json({ message: 'Invalid input.' });
  }
  logger.error('http.unhandled_error', {
    error: serializeError(error),
  });
  return res.status(500).json({ message: 'An unknown error occurred.' });
};
