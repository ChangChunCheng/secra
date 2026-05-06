/**
 * Mask sensitive parts of a webhook-style URL while keeping enough prefix
 * for users to recognize which integration it belongs to.
 *
 * Examples (asterisks substituted to avoid JSDoc confusion):
 *   https://hooks.slack.com/services/T123/B456/xyz789
 *     becomes  https://hooks.slack.com/services/Txxx/Bxxx/xxx
 *   https://discord.com/api/webhooks/12345/abcdef
 *     becomes  https://discord.com/api/webhooks/xxx/xxx
 */
export function maskWebhookURL(input: string): string {
  if (!input) return '';
  try {
    const url = new URL(input);
    const segments = url.pathname.split('/').filter(Boolean);
    const masked = segments.map((s) => {
      if (s.length <= 1) return s;
      return /^[A-Z]/i.test(s) ? `${s.charAt(0)}***` : '***';
    });
    return `${url.protocol}//${url.host}/${masked.join('/')}`;
  } catch {
    if (input.length <= 8) return '***';
    return `${input.slice(0, 8)}***`;
  }
}
