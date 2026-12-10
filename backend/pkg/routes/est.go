// SPDX-License-Identifier: AGPL-3.0-only

package routes

import (
	"github.com/gin-gonic/gin"
	middleware "github.com/lamassuiot/lamassuiot/v4/connectors/authz/sdk/gin-middleware"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/controllers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
)

// NewESTHttpRoutes mounts the EST endpoints (RFC 7030) under /.well-known/est on the given
// router and returns that group. It is backed by any services.ESTService, so it can be reused
// by other modules (e.g. an EST proxy) besides the DMS Manager.
func NewESTHttpRoutes(logger *logrus.Entry, router *gin.RouterGroup, svc services.ESTService) *gin.RouterGroup {
	registerESTRoutes(logger, middleware.NewContractRouter(router), svc)
	return router.Group("/.well-known/est")
}

// Enrollment policy is evaluated by ESTService using the selected authentication profile.
func registerESTRoutes(logger *logrus.Entry, contract *middleware.ContractRouter, svc services.ESTService) {
	routes := controllers.NewESTHttpRoutes(logger, svc)

	est := contract.Group("/.well-known/est")

	est.GET("/cacerts", middleware.Public(), routes.GetCACerts)
	est.GET("/:aps/cacerts", middleware.Public(), routes.GetCACerts)

	est.POST("/simpleenroll", middleware.DelegatedAuthorization("est"), routes.EnrollReenroll)
	est.POST("/:aps/simpleenroll", middleware.DelegatedAuthorization("est"), routes.EnrollReenroll)

	est.POST("/simplereenroll", middleware.DelegatedAuthorization("est"), routes.EnrollReenroll)
	est.POST("/:aps/simplereenroll", middleware.DelegatedAuthorization("est"), routes.EnrollReenroll)

	est.POST("/serverkeygen", middleware.DelegatedAuthorization("est"), routes.ServerKeyGen)
	est.POST("/:aps/serverkeygen", middleware.DelegatedAuthorization("est"), routes.ServerKeyGen)
}
