import { Person } from '@/models/user';
import { maskRecoveryEmail, sendNotice } from '@/services/recoveryEmail';
import { logger, serializeError } from '@/utils/logger';
import { sendSecurityAlertPush } from '@/utils/webPush';
import { notifySecurityAlert } from '@/ws/deviceAuthWs';
import type { SecurityAlertEvent } from '@contract/index';

const alertLogger = logger.child({ component: 'accountAlerts' });

/**
 * Tells the owner that a new way into the account was used or made: email to the main inbox, push and
 * in-app alert to the other trusted devices. Call it after the change is stored; fire-and-forget, so it
 * never delays or undoes what it is about. `kid` is the device that did it.
 */
export function announceAccountAccess(personId: string, event: SecurityAlertEvent, kid?: string): void {
  void (async () => {
    const person = await Person.findById(personId).select('email publicKeys').lean();
    if (!person) return;
    const deviceLabel = person.publicKeys?.find((k) => k.kid === kid)?.label ?? undefined;
    notifySecurityAlert(personId, { event, kid, deviceLabel });
    sendNotice(person.email, {
      kind: 'security_alert',
      to: 'main',
      account: maskRecoveryEmail(person.email),
      event,
      deviceLabel,
      at: new Date(),
    });
    await sendSecurityAlertPush(personId, { event, kid, deviceLabel });
  })().catch((error) =>
    alertLogger.warn('account_alert.failed', { personId, event, error: serializeError(error) })
  );
}
