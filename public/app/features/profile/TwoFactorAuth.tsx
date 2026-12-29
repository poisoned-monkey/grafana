import { type FormEvent, useId, useState } from 'react';
import { useAsync } from 'react-use';

import { t } from '@grafana/i18n';
import { getBackendSrv } from '@grafana/runtime';
import { Banner, Button, Field, Input, Stack } from '@grafana/ui';

const endpoint = '/api/user/totp';

interface Setup {
  secret: string;
  qr: string;
}

export function TwoFactorAuth() {
  const passwordId = useId();
  const codeId = useId();
  const [enabled, setEnabled] = useState(false);
  const [setup, setSetup] = useState<Setup>();
  const [codes, setCodes] = useState<string[]>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const status = useAsync(async () => {
    const result = await getBackendSrv().get<{ enabled: boolean }>(endpoint);
    setEnabled(result.enabled);
  }, []);

  if (status.loading) {
    return null;
  }
  if (status.error) {
    return <Banner variant="error" title={t('profile.totp.load-error', 'Could not load two-factor settings')} />;
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const password = data.get('password');
    const code = data.get('code');
    setFailed(false);
    setBusy(true);
    try {
      const options = { showErrorAlert: false };
      if (enabled) {
        await getBackendSrv().post(endpoint, { action: 'disable', password, code }, options);
        setEnabled(false);
      } else if (setup) {
        const result = await getBackendSrv().post<{ recoveryCodes: string[] }>(
          endpoint,
          { action: 'confirm', password, code },
          options
        );
        setCodes(result.recoveryCodes);
        setSetup(undefined);
        setEnabled(true);
      } else {
        const result = await getBackendSrv().post<Setup>(endpoint, { action: 'begin', password }, options);
        setSetup(result);
        return;
      }
      form.reset();
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Stack direction="column" gap={2} alignItems="flex-start">
      <h3>{t('profile.totp.heading', 'Two-factor authentication')}</h3>
      {codes ? (
        <>
          <Banner variant="success" title={t('profile.totp.saved', 'Two-factor authentication enabled')} />
          <p>
            {t(
              'profile.totp.save-codes',
              'Save these one-time recovery codes somewhere safe. They will only be shown once.'
            )}
          </p>
          <pre>{codes.join('\n')}</pre>
          <Button onClick={() => setCodes(undefined)}>{t('profile.totp.done', 'I saved my codes')}</Button>
        </>
      ) : (
        <form onSubmit={submit}>
          <p>
            {enabled
              ? t('profile.totp.enabled', 'An authenticator is required for password sign-in.')
              : t(
                  'profile.totp.info',
                  'Use an authenticator app when signing in with your password. This disables HTTP Basic access for your account.'
                )}
          </p>
          <Field label={t('profile.totp.password', 'Current password')}>
            <Input id={passwordId} name="password" type="password" autoComplete="current-password" required />
          </Field>
          {setup && (
            <>
              <p>
                {t(
                  'profile.totp.scan',
                  'Scan the QR code or enter the key in your authenticator app. Complete setup within 10 minutes.'
                )}
              </p>
              <img
                src={'data:image/png;base64,' + setup.qr}
                alt={t('profile.totp.qr', 'Authenticator setup QR code')}
              />
              <pre>{setup.secret}</pre>
            </>
          )}
          {(setup || enabled) && (
            <Field
              label={
                enabled
                  ? t('profile.totp.disable-code', 'Authenticator or recovery code')
                  : t('profile.totp.code', 'Authenticator code')
              }
            >
              <Input id={codeId} name="code" autoComplete="one-time-code" autoCapitalize="none" required />
            </Field>
          )}
          {failed && (
            <Banner
              variant="error"
              title={t(
                'profile.totp.failed',
                'Could not update two-factor authentication. Check your credentials and try again.'
              )}
            />
          )}
          <Stack>
            <Button type="submit" disabled={busy} variant={enabled ? 'destructive' : 'primary'}>
              {enabled
                ? t('profile.totp.disable', 'Disable two-factor authentication')
                : setup
                  ? t('profile.totp.enable', 'Enable two-factor authentication')
                  : t('profile.totp.begin', 'Set up authenticator')}
            </Button>
            {setup && (
              <Button
                type="reset"
                variant="secondary"
                disabled={busy}
                onClick={() => {
                  setSetup(undefined);
                  setFailed(false);
                }}
              >
                {t('profile.totp.cancel', 'Cancel')}
              </Button>
            )}
          </Stack>
        </form>
      )}
    </Stack>
  );
}
