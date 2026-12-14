import { logger } from '@/utils/logger';
import { EmailSendError, GmailConfig, isSimpleEmailAddress, sendGmailMessage } from './gmail';
import { CodeEmailPurpose, renderCodeEmail } from './template';

const emailLogger = logger.child({ component: 'email' });

/**
 * True inside `node --test` (or NODE_ENV=test). The repo's .env holds real Gmail credentials and
 * some tests boot the real app (which loads .env), so the env-driven sender is force-disabled
 * under the test runner: tests can never send a real email. Gmail transport tests call
 * `sendGmailMessage` directly with an explicit config and a mocked fetch.
 */
function isTestRuntime(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.NODE_ENV === 'test' || Boolean(env.NODE_TEST_CONTEXT);
}

/** Reads the Gmail sender config from env; null when any value is missing or malformed. */
export function getGmailConfigFromEnv(env: NodeJS.ProcessEnv = process.env): GmailConfig | null {
  if (isTestRuntime(env)) return null;
  const clientId = env.GMAIL_CLIENT_ID?.trim();
  const clientSecret = env.GMAIL_CLIENT_SECRET?.trim();
  const refreshToken = env.GMAIL_REFRESH_TOKEN?.trim();
  const sender = env.GMAIL_SENDER?.trim();
  if (!clientId || !clientSecret || !refreshToken || !sender || !isSimpleEmailAddress(sender)) {
    return null;
  }
  return { clientId, clientSecret, refreshToken, sender, senderName: 'Splitr' };
}

export type CodeDeliveryResult = 'sent' | 'logged';

export class EmailUnavailableError extends Error {
  constructor() {
    super('Email delivery is not configured.');
    this.name = 'EmailUnavailableError';
  }
}

/** Whether a code request can be served: production needs real Gmail credentials. */
export function isEmailDeliveryAvailable(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.NODE_ENV !== 'production' || getGmailConfigFromEnv(env) !== null;
}

/**
 * Delivery seam (an object so tests can `t.mock.method(emailDelivery, 'sendCodeEmail', ...)`).
 * `emailHashPrefix` is the only recipient identifier that may appear in logs.
 */
export const emailDelivery = {
  async sendCodeEmail(input: {
    to: string;
    code: string;
    purpose: CodeEmailPurpose;
    emailHashPrefix: string;
  }): Promise<CodeDeliveryResult> {
    const config = getGmailConfigFromEnv();
    if (!config) {
      if (process.env.NODE_ENV === 'production') {
        throw new EmailUnavailableError();
      }
      // Development without credentials: never send. The code itself is only printed when
      // NODE_ENV is explicitly "development" (local testing); never in test/staging/production.
      emailLogger.info('email.code_would_be_sent', {
        purpose: input.purpose,
        emailHash: input.emailHashPrefix,
        ...(process.env.NODE_ENV === 'development' ? { developmentCode: input.code } : {}),
      });
      return 'logged';
    }
    const rendered = renderCodeEmail(input.code, input.purpose);
    try {
      await sendGmailMessage(config, { to: input.to, ...rendered });
    } catch (err) {
      emailLogger.error('email.send_failed', {
        purpose: input.purpose,
        emailHash: input.emailHashPrefix,
        stage: err instanceof EmailSendError ? err.stage : 'build',
        status: err instanceof EmailSendError ? err.status : null,
        reason: err instanceof EmailSendError ? err.reason : 'internal',
      });
      throw err;
    }
    emailLogger.info('email.code_sent', {
      purpose: input.purpose,
      emailHash: input.emailHashPrefix,
    });
    return 'sent';
  },
};

export { renderCodeEmail } from './template';
export type { CodeEmailPurpose } from './template';
