package routes

import (
	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/controllers"
	authzcore "github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/core"
	middleware "github.com/lamassuiot/lamassuiot/v4/connectors/authz/sdk/gin-middleware"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
)

func NewTenantManagerHTTPLayer(router *gin.RouterGroup, svc services.TenantManagerService, authzConf config.AuthzClient, logger *logrus.Entry) {
	registerTenantManagerRoutes(router, svc, newRemoteAuthzEngine(authzConf, models.TenantManagerSource, logger), logger)
}

func registerTenantManagerRoutes(router *gin.RouterGroup, svc services.TenantManagerService, engine authzcore.AuthzEngine, logger *logrus.Entry) *middleware.ContractRouter {
	routes := controllers.NewTenantManagerHttpRoutes(svc)
	authzMw := pkiAuthz(engine, "controlplane", "tenant", logger)
	idKey := map[string]string{"id": "id"}

	rv1 := middleware.NewContractRouter(router.Group("/v1"))

	rv1.GET("/tenants", authzMw.List(), routes.GetTenants)
	rv1.POST("/tenants", authzMw.Global("create"), routes.CreateTenant)
	rv1.GET("/tenants/:id", authzMw.Resource("read", idKey), routes.GetTenantByID)
	rv1.PUT("/tenants/:id", authzMw.Resource("update", idKey), routes.UpdateTenant)
	rv1.PUT("/tenants/:id/status", authzMw.Resource("status-update", idKey), routes.UpdateTenantStatus)
	return rv1
}
