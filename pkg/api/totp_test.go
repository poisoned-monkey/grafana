package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	otp "github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/infra/tracing"
	"github.com/grafana/grafana/pkg/models/usertoken"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/authn/totp"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/services/login/authinfotest"
	"github.com/grafana/grafana/pkg/services/loginattempt/loginattempttest"
	"github.com/grafana/grafana/pkg/services/secrets/fakes"
	"github.com/grafana/grafana/pkg/services/secrets/manager"
	"github.com/grafana/grafana/pkg/services/user"
	"github.com/grafana/grafana/pkg/services/user/usertest"
	"github.com/grafana/grafana/pkg/setting"
	"github.com/grafana/grafana/pkg/util"
	"github.com/grafana/grafana/pkg/web"
)

func TestIntegrationUserTOTP(t *testing.T) {
	if testing.Short() {
		t.Skip("requires a migrated database")
	}
	hash, err := util.EncodePassword("correct", "salt")
	require.NoError(t, err)
	hs := &HTTPServer{
		Cfg: setting.NewCfg(), SQLStore: db.NewTestStore(t), tracer: tracing.InitializeTracerForTest(),
		SecretsService:      manager.SetupTestService(t, fakes.NewFakeSecretsStore()),
		authInfoService:     &authinfotest.FakeService{ExpectedError: user.ErrUserNotFound},
		userService:         &usertest.FakeUserService{ExpectedUser: &user.User{ID: 42, Login: "alice", Password: user.Password(hash), Salt: "salt"}},
		loginAttemptService: loginattempttest.FakeLoginAttemptService{ExpectedValid: true},
	}
	request := func(path, body string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		return req
	}
	post := func(body string) response.Response {
		c := &contextmodel.ReqContext{
			Context:      &web.Context{Req: request("/api/user/totp", body), Resp: web.NewResponseWriter(http.MethodPost, httptest.NewRecorder())},
			SignedInUser: &user.SignedInUser{UserID: 42, Login: "alice"}, UserToken: &usertoken.UserToken{},
		}
		result := hs.userTOTP(c)
		require.Equal(t, "no-store", c.Resp.Header().Get("Cache-Control"))
		return result
	}
	require.Equal(t, http.StatusForbidden, post(`{"action":"begin","password":"wrong"}`).Status())
	setup := post(`{"action":"begin","password":"correct"}`)
	require.Equal(t, http.StatusOK, setup.Status())
	var key totp.Setup
	require.NoError(t, json.Unmarshal(setup.Body(), &key))
	var stored string
	require.NoError(t, hs.SQLStore.GetSqlxSession().Get(t.Context(), &stored, "SELECT value FROM secrets WHERE namespace='auth.totp'"))
	ciphertext, err := base64.RawStdEncoding.DecodeString(stored)
	require.NoError(t, err)
	require.NotContains(t, string(ciphertext), key.Secret)
	plaintext, err := hs.SecretsService.Decrypt(t.Context(), ciphertext)
	require.NoError(t, err)
	require.Contains(t, string(plaintext), key.Secret)
	code, err := otp.GenerateCode(key.Secret, time.Now())
	require.NoError(t, err)
	confirm := post(`{"action":"confirm","password":"correct","code":"` + code + `"}`)
	require.Equal(t, http.StatusOK, confirm.Status())
	var recovery struct {
		RecoveryCodes []string `json:"recoveryCodes"`
	}
	require.NoError(t, json.Unmarshal(confirm.Body(), &recovery))
	require.Len(t, recovery.RecoveryCodes, 8)

	local := clients.ProvideGrafana(hs.Cfg, hs.userService, hs.tracer)
	password := clients.ProvidePassword(hs.loginAttemptService, hs.tracer, local)
	password.VerifySecondFactor = totp.New(hs.SQLStore.GetSqlxSession(), hs.SecretsService).Verify
	login := func(code string) (*authn.Identity, error) {
		r := request("/login", `{"user":"alice","password":"correct","code":"`+code+`"}`)
		return clients.ProvideForm(password).Authenticate(t.Context(), &authn.Request{HTTPRequest: r})
	}
	id, err := login("")
	require.Error(t, err)
	require.Nil(t, id)
	require.Contains(t, string(response.Err(err).Body()), "password-auth.totp-required")
	_, err = login(recovery.RecoveryCodes[0])
	require.NoError(t, err)
	_, err = login(recovery.RecoveryCodes[0])
	require.Error(t, err)
	require.Equal(t, http.StatusBadRequest, post(`{"action":"disable","password":"correct"}`).Status())
	require.Equal(t, http.StatusOK, post(`{"action":"disable","password":"correct","code":"`+recovery.RecoveryCodes[1]+`"}`).Status())
	_, err = login("")
	require.NoError(t, err)
}
