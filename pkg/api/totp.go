package api

import (
	"net/http"

	"github.com/grafana/grafana/pkg/api/response"
	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/clients"
	"github.com/grafana/grafana/pkg/services/authn/totp"
	contextmodel "github.com/grafana/grafana/pkg/services/contexthandler/model"
	"github.com/grafana/grafana/pkg/web"
)

func (hs *HTTPServer) userTOTP(c *contextmodel.ReqContext) response.Response {
	c.Resp.Header().Set("Cache-Control", "no-store")
	ctx := c.Req.Context()
	id, errResponse := hs.getUserID(c)
	if errResponse != nil {
		return errResponse
	}
	if c.UserToken == nil {
		return response.Error(http.StatusForbidden, "A user session is required", nil)
	}
	if rsp := hs.errOnExternalUser(ctx, id); rsp != nil {
		return rsp
	}

	svc := totp.New(hs.SQLStore.GetSqlxSession(), hs.SecretsService)
	if c.Req.Method == http.MethodGet {
		enabled, err := svc.Enabled(ctx, id)
		if err != nil {
			return response.Error(http.StatusInternalServerError, "Cannot read two-factor settings", nil)
		}
		return response.JSON(http.StatusOK, map[string]bool{"enabled": enabled})
	}

	var form struct {
		Action   string `json:"action" binding:"Required"`
		Password string `json:"password" binding:"Required"`
		Code     string `json:"code"`
	}
	c.Req.Body = http.MaxBytesReader(c.Resp, c.Req.Body, maxPreAuthFormBodySize)
	if err := web.Bind(c.Req, &form); err != nil {
		return response.Error(http.StatusBadRequest, "Invalid request", nil)
	}

	// Recheck the session owner's local password with the usual login attempt limits.
	// The second factor is checked and consumed by Confirm or Disable below.
	local := clients.ProvideGrafana(hs.Cfg, hs.userService, hs.tracer)
	password := clients.ProvidePassword(hs.loginAttemptService, hs.tracer, local)
	identity, err := password.AuthenticatePassword(ctx, &authn.Request{HTTPRequest: c.Req}, c.Login, form.Password)
	if err != nil {
		return response.Error(http.StatusForbidden, "Password verification failed", nil)
	}
	verifiedID, err := identity.GetInternalID()
	if err != nil || verifiedID != id {
		return response.Error(http.StatusForbidden, "Password verification failed", nil)
	}

	switch form.Action {
	case "begin":
		setup, err := svc.Begin(ctx, id, c.Login)
		if err == nil {
			return response.JSON(http.StatusOK, setup)
		}
	case "confirm":
		codes, err := svc.Confirm(ctx, id, form.Code)
		if err == nil {
			return response.JSON(http.StatusOK, map[string][]string{"recoveryCodes": codes})
		}
	case "disable":
		if err := svc.Disable(ctx, id, form.Code); err == nil {
			return response.JSON(http.StatusOK, map[string]bool{"enabled": false})
		}
	}
	return response.Error(http.StatusBadRequest, "Unable to change two-factor authentication settings", nil)
}
