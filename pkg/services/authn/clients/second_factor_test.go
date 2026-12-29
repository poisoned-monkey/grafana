package clients

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	claims "github.com/grafana/authlib/types"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	"github.com/grafana/grafana/pkg/services/authn/totp"
	"github.com/grafana/grafana/pkg/services/login"
	"github.com/grafana/grafana/pkg/services/loginattempt/loginattempttest"
)

func TestPasswordSecondFactor(t *testing.T) {
	ctx := t.Context()
	identity := &authn.Identity{ID: "42", Type: claims.TypeUser, AuthenticatedBy: login.PasswordAuthModule}
	client := ProvidePassword(loginattempttest.FakeLoginAttemptService{ExpectedValid: true}, tracing.InitializeTracerForTest(), authntest.FakePasswordClient{ExpectedIdentity: identity})
	client.VerifySecondFactor = func(_ context.Context, id int64, code string) error {
		require.Equal(t, int64(42), id)
		switch code {
		case "":
			return totp.ErrRequired
		case "012345":
			return nil
		default:
			return totp.ErrInvalid
		}
	}
	form := ProvideForm(client)
	request := func(body string) *authn.Request {
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		return &authn.Request{HTTPRequest: r}
	}
	for _, body := range []string{`{"user":"a","password":"p"}`, `{"user":"a","password":"p","code":"bad"}`} {
		got, err := form.Authenticate(ctx, request(body))
		require.Error(t, err)
		require.Nil(t, got)
	}
	got, err := form.Authenticate(ctx, request(`{"user":"a","password":"p","code":"012345"}`))
	require.NoError(t, err)
	require.Same(t, identity, got)
	basic := httptest.NewRequest(http.MethodGet, "/api/user", nil)
	basic.SetBasicAuth("a", "p")
	got, err = ProvideBasic(client).Authenticate(ctx, &authn.Request{HTTPRequest: basic})
	require.Error(t, err)
	require.Nil(t, got)

	identity.AuthenticatedBy = login.LDAPAuthModule
	got, err = form.Authenticate(ctx, request(`{"user":"a","password":"p"}`))
	require.NoError(t, err)
	require.Same(t, identity, got)
}
