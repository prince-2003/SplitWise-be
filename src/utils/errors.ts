import { Response } from 'express';

export class AppError extends Error {
  statusCode: number;
  details?: Record<string, any>;

  constructor(message: string, statusCode: number, details?: Record<string, any>) {
    super(message);
    this.name = new.target.name;
    this.statusCode = statusCode;
    this.details = details;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class BadRequestError extends AppError {
  constructor(message: string, details?: Record<string, any>) {
    super(message, 400, details);
  }
}

export class UnauthorizedError extends AppError {
  constructor(message: string, details?: Record<string, any>) {
    super(message, 401, details);
  }
}

export class ForbiddenError extends AppError {
  constructor(message: string, details?: Record<string, any>) {
    super(message, 403, details);
  }
}

export class NotFoundError extends AppError {
  constructor(message: string, details?: Record<string, any>) {
    super(message, 404, details);
  }
}

export class ConflictError extends AppError {
  constructor(message: string, details?: Record<string, any>) {
    super(message, 409, details);
  }
}

export class TooManyRequestsError extends AppError {
  constructor(message: string, details?: Record<string, any>) {
    super(message, 429, details);
  }
}

export const sendErrorResponse = (res: Response, error: unknown): Response => {
  if (error instanceof AppError) {
    return res.status(error.statusCode).json({
      message: error.message,
      ...(error.details || {}),
    });
  }
  if (error instanceof Error && error.name === 'ValidationError') {
    return res.status(400).json({ message: error.message });
  }
  return res.status(500).json({ message: 'An unknown error occurred.' });
};
