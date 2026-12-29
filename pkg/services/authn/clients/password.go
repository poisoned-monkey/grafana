package clients

import (
	"context"
	"errors"

	"go.opentelemetry.io/otel/trace"

	"github.com/grafana/grafana/pkg/apimachinery/errutil"
	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/totp"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/loginattempt"
	"github.com/grafana/grafana/pkg/web"
)

var (
	errInvalidPassword                    = errutil.Unauthorized("password-auth.invalid", errutil.WithPublicMessage("Invalid password or username"))
	errPasswordAuthFailed                 = errutil.Unauthorized("password-auth.failed", errutil.WithPublicMessage("Invalid username or password"))
	errPasswordClientTooManyLoginAttempts = errutil.Unauthorized("login-attempt.blocked", errutil.WithPublicMessage("Login temporarily blocked"))
)

var _ authn.PasswordClient = (*Password)(nil)

func ProvidePassword(loginAttempts loginattempt.Service, tracer trace.Tracer, clients ...authn.PasswordClient) *Password {
	return &Password{loginAttempts: loginAttempts, clients: clients, log: log.New("authn.password"), tracer: tracer}
}

type Password struct {
	VerifySecondFactor func(context.Context, int64, string) error
	loginAttempts      loginattempt.Service
	clients            []authn.PasswordClient
	log                log.Logger
	tracer             trace.Tracer
}

func (c *Password) AuthenticatePassword(ctx context.Context, r *authn.Request, username, password string) (*authn.Identity, error) {
	ctx, span := c.tracer.Start(ctx, "authn.password.AuthenticatePassword")
	defer span.End()
	r.SetMeta(authn.MetaKeyUsername, username)

	ok, err := c.loginAttempts.Validate(ctx, username)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errPasswordAuthFailed.Errorf("too many consecutive incorrect login attempts for user - login for user temporarily blocked")
	}

	ok, err = c.loginAttempts.ValidateIPAddress(ctx, web.RemoteAddr(r.HTTPRequest))
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errPasswordClientTooManyLoginAttempts.Errorf("too many consecutive incorrect login attempts for IP address - login for IP address temporarily blocked")
	}

	if len(password) == 0 {
		return nil, errPasswordAuthFailed.Errorf("no password provided")
	}

	var clientErrs error
	for _, pwClient := range c.clients {
		identity, clientErr := pwClient.AuthenticatePassword(ctx, r, username, password)
		clientErrs = errors.Join(clientErrs, clientErr)
		// we always try next client on any error
		if clientErr != nil {
			c.log.FromContext(ctx).Debug("Failed to authenticate password identity", "client", pwClient, "error", clientErr)
			continue
		}

		if identity == nil {
			continue
		}

		// Enforce the factor here so HTTP Basic cannot bypass the form challenge.
		if c.VerifySecondFactor != nil && identity.AuthenticatedBy == login.PasswordAuthModule {
			id, err := identity.GetInternalID()
			if err != nil {
				return nil, err
			}
			code, _ := ctx.Value(secondFactorKey{}).(string)
			if err = c.VerifySecondFactor(ctx, id, code); errors.Is(err, totp.ErrRequired) {
				return nil, errutil.Unauthorized("password-auth.totp-required", errutil.WithPublicMessage("Enter your authentication code")).Errorf("second factor required")
			} else if err != nil {
				return nil, errutil.Unauthorized("password-auth.totp-invalid", errutil.WithPublicMessage("Invalid or expired code")).Errorf("second factor verification failed")
			}
		}
		return identity, nil
	}

	err = c.loginAttempts.Add(ctx, username, web.RemoteAddr(r.HTTPRequest))
	if err != nil {
		return nil, err
	}

	return nil, errPasswordAuthFailed.Errorf("failed to authenticate identity: %w", clientErrs)
}
