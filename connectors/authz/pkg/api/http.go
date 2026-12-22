package api

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	httpserver "github.com/lamassuiot/lamassuiot/v4/core/pkg/http/server"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
)

const httpServerTimeout = 10 * time.Second

var authzHTTPOptions = httpserver.Options{
	Recovery:          true,
	ReadHeaderTimeout: httpServerTimeout,
}

func newGinEngine(logger *logrus.Entry) *gin.Engine {
	return httpserver.NewGinEngine(logger, authzHTTPOptions)
}

func runHTTPRouter(logger *logrus.Entry, router http.Handler, cfg cconfig.HttpServer, info models.APIServiceInfo, openAPI []byte) (int, error) {
	return httpserver.RunHTTPRouter(logger, router, cfg, info, openAPI, authzHTTPOptions)
}
