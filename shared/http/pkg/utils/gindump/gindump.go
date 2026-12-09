package gindump

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

func Dump() gin.HandlerFunc {
	return DumpWithOptions(true, true, true, true, nil)
}

// SensitiveBody reports whether the body of a request to path, and of its response, must stay out of dumps: the KMS
// encrypt and decrypt endpoints carry plaintext (KMIP C4 anti-goal: no plaintext in logs), the KMS and CA imports carry
// private keys, and the EST server-side key generation returns one.
func SensitiveBody(path string) bool {
	for _, suffix := range []string{"/encrypt", "/decrypt", "/keys/import", "/cas/import", "/serverkeygen"} {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}

func DumpWithOptions(showReq bool, showResp bool, showBody bool, showHeaders bool, cb func(dumpStr string)) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		var strB strings.Builder
		showBody := showBody && !SensitiveBody(ctx.Request.URL.Path)

		if showReq {
			strB.WriteString(DumpRequest(ctx.Request, showHeaders, showBody))
		}

		ctx.Writer = &bodyWriter{bodyCache: bytes.NewBufferString(""), ResponseWriter: ctx.Writer}
		ctx.Next()

		if showResp {
			strB.WriteString(DumpResponseWriter(ctx.Writer, showHeaders, showBody))
		}

		if cb != nil {
			cb(strB.String())
		} else {
			fmt.Println(strB.String())
		}
	}
}

type bodyWriter struct {
	gin.ResponseWriter
	bodyCache *bytes.Buffer
}

// rewrite Write()
func (w *bodyWriter) Write(b []byte) (int, error) {
	// Event streams are unbounded; caching them would grow memory for as long as the stream lives.
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/event-stream") {
		w.bodyCache.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap exposes the wrapped writer so http.ResponseController can reach the net/http one.
func (w *bodyWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// bodyAllowedForStatus is a copy of http.bodyAllowedForStatus non-exported function.
func bodyAllowedForStatus(status int) bool {
	switch {
	case status >= 100 && status <= 199:
		return false
	case status == http.StatusNoContent:
		return false
	case status == http.StatusNotModified:
		return false
	}
	return true
}
