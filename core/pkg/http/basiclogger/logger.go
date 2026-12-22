package basiclogger

import (
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/sirupsen/logrus"
)

// UseLogger records only the route template, never user-supplied path segments,
// query strings, headers or bodies. An unmatched request has no template.
func UseLogger(logger *logrus.Entry) gin.HandlerFunc {
	return func(c *gin.Context) {
		lReq := helpers.ConfigureLogger(c.Request.Context(), logger)
		start := time.Now()
		c.Next()
		lReq.Debugf("%s %s %d in %s", c.Request.Method, c.FullPath(), c.Writer.Status(), time.Since(start))
	}
}
