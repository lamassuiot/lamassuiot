package routes

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/core"
	httpserver "github.com/lamassuiot/lamassuiot/v4/core/pkg/http/server"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func TestSensitiveServerLogs(t *testing.T) {
	for _, level := range []logrus.Level{logrus.DebugLevel, logrus.TraceLevel} {
		t.Run(level.String(), func(t *testing.T) {
			var out bytes.Buffer
			l := logrus.New()
			l.SetOutput(&out)
			l.SetLevel(level)
			r := httpserver.NewGinEngine(logrus.NewEntry(l), httpserver.Options{})
			token := "Bearer header." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"visible-caller","private":"hidden-claim"}`)) + ".hidden-signature"
			r.POST("/import/:id", func(c *gin.Context) {
				b, err := io.ReadAll(c.Request.Body)
				require.NoError(t, err)
				require.Contains(t, string(b), "hidden-body")
				require.Equal(t, token, c.GetHeader("Authorization"))
				claims, _ := c.Request.Context().Value(core.LamassuContextKeyAuthContext).(map[string]any)
				require.Equal(t, "hidden-claim", claims["private"])
				c.Header("Set-Cookie", "hidden-cookie")
				c.JSON(200, gin.H{"key": "hidden-response"})
			})
			req := httptest.NewRequest(http.MethodPost, "/import/hidden-path?access_token=hidden-token", strings.NewReader(`{"private_key":"hidden-body"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", token)
			req.Header.Set("User-Agent", "hidden-header")
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			require.Equal(t, 200, w.Code)
			require.Contains(t, w.Body.String(), "hidden-response")
			require.NotContains(t, out.String(), "hidden-")
			require.Contains(t, out.String(), "visible-caller")
			require.Contains(t, out.String(), "POST /import/:id")
			require.Contains(t, out.String(), "200")
		})
	}
}
