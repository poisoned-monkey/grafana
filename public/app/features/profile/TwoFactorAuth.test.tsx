import { screen, waitFor } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { render } from 'test/test-utils';

import { setBackendSrv } from '@grafana/runtime';
import server, { setupMockServer } from '@grafana/test-utils/server';
import { backendSrv } from 'app/core/services/backend_srv';

import { TwoFactorAuth } from './TwoFactorAuth';

setBackendSrv(backendSrv);
setupMockServer();

it('confirms the authenticator, displays recovery codes once and requires fresh credentials to disable', async () => {
  const requests: unknown[] = [];
  server.use(
    http.get('/api/user/totp', () => HttpResponse.json({ enabled: false })),
    http.post('/api/user/totp', async ({ request }) => {
      const body = await request.json();
      requests.push(body);
      if (requests.length === 1) {
        return HttpResponse.json({ qr: 'cXI=', secret: 'SETUPKEY' });
      }
      if (requests.length === 2) {
        return HttpResponse.json({ recoveryCodes: ['backup-code'] });
      }
      return HttpResponse.json({ enabled: false });
    })
  );
  const { user } = render(<TwoFactorAuth />);
  await user.type(await screen.findByLabelText('Current password'), 'test');
  await user.click(screen.getByRole('button', { name: 'Set up authenticator' }));
  expect(await screen.findByText('SETUPKEY')).toBeInTheDocument();
  await user.type(screen.getByLabelText('Authenticator code'), '012345');
  await user.click(screen.getByRole('button', { name: 'Enable two-factor authentication' }));
  expect(await screen.findByText('backup-code')).toBeInTheDocument();
  expect(screen.queryByText('SETUPKEY')).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'I saved my codes' }));
  expect(screen.queryByText('backup-code')).not.toBeInTheDocument();
  expect(screen.getByLabelText('Current password')).toHaveValue('');
  await user.type(screen.getByLabelText('Current password'), 'test');
  await user.type(screen.getByLabelText('Authenticator or recovery code'), 'backup-code');
  await user.click(screen.getByRole('button', { name: 'Disable two-factor authentication' }));
  await waitFor(() => expect(screen.getByRole('button', { name: 'Set up authenticator' })).toBeEnabled());
  expect(requests).toEqual([
    { action: 'begin', password: 'test' },
    { action: 'confirm', password: 'test', code: '012345' },
    { action: 'disable', password: 'test', code: 'backup-code' },
  ]);
});
