package controllers

import (
	"errors"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	corequery "github.com/lamassuiot/lamassuiot/v4/core/pkg/query"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

type tenantManagerHttpRoutes struct {
	svc services.TenantManagerService
}

func NewTenantManagerHttpRoutes(svc services.TenantManagerService) *tenantManagerHttpRoutes {
	return &tenantManagerHttpRoutes{
		svc: svc,
	}
}

func (r *tenantManagerHttpRoutes) GetTenants(ctx *gin.Context) {
	queryParams, err := corequery.FilterQuery(ctx.Request, resources.TenantFilterableFields)
	if err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	tenants := []models.Tenant{}
	nextBookmark, err := r.svc.GetTenants(ctx.Request.Context(), services.GetTenantsInput{
		ListInput: resources.ListInput[models.Tenant]{
			QueryParameters: queryParams,
			ExhaustiveRun:   false,
			ApplyFunc: func(tenant models.Tenant) {
				tenants = append(tenants, tenant)
			},
		},
	})
	if err != nil {
		ctx.JSON(500, gin.H{"err": err.Error()})
		return
	}

	ctx.JSON(200, resources.GetTenantsResponse{
		IterableList: resources.IterableList[models.Tenant]{
			NextBookmark: nextBookmark,
			List:         tenants,
		},
	})
}

func (r *tenantManagerHttpRoutes) GetTenantByID(ctx *gin.Context) {
	type uriParams struct {
		ID string `uri:"id" binding:"required"`
	}

	var params uriParams
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	tenant, err := r.svc.GetTenantByID(ctx.Request.Context(), services.GetTenantByIDInput{
		ID: params.ID,
	})
	if err != nil {
		switch {
		case errors.Is(err, errs.ErrTenantNotFound):
			ctx.JSON(404, gin.H{"err": err.Error()})
		default:
			ctx.JSON(500, gin.H{"err": err.Error()})
		}
		return
	}

	ctx.JSON(200, tenant)
}

func (r *tenantManagerHttpRoutes) CreateTenant(ctx *gin.Context) {
	var requestBody resources.CreateTenantBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	tenant, err := r.svc.CreateTenant(ctx.Request.Context(), services.CreateTenantInput{
		Name:        requestBody.Name,
		Description: requestBody.Description,
	})
	if err != nil {
		switch {
		case errors.Is(err, errs.ErrValidateBadRequest):
			ctx.JSON(400, gin.H{"err": err.Error()})
		case errors.Is(err, errs.ErrTenantAlreadyExists):
			ctx.JSON(409, gin.H{"err": err.Error()})
		default:
			ctx.JSON(500, gin.H{"err": err.Error()})
		}
		return
	}

	ctx.JSON(201, tenant)
}

func (r *tenantManagerHttpRoutes) UpdateTenant(ctx *gin.Context) {
	type uriParams struct {
		ID string `uri:"id" binding:"required"`
	}

	var params uriParams
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	var requestBody resources.UpdateTenantBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	tenant, err := r.svc.UpdateTenant(ctx.Request.Context(), services.UpdateTenantInput{
		ID:          params.ID,
		Name:        requestBody.Name,
		Description: requestBody.Description,
	})
	if err != nil {
		switch {
		case errors.Is(err, errs.ErrValidateBadRequest):
			ctx.JSON(400, gin.H{"err": err.Error()})
		case errors.Is(err, errs.ErrTenantNotFound):
			ctx.JSON(404, gin.H{"err": err.Error()})
		case errors.Is(err, errs.ErrTenantAlreadyExists):
			ctx.JSON(409, gin.H{"err": err.Error()})
		default:
			ctx.JSON(500, gin.H{"err": err.Error()})
		}
		return
	}

	ctx.JSON(200, tenant)
}

func (r *tenantManagerHttpRoutes) UpdateTenantStatus(ctx *gin.Context) {
	type uriParams struct {
		ID string `uri:"id" binding:"required"`
	}

	var params uriParams
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	var requestBody resources.UpdateTenantStatusBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	tenant, err := r.svc.UpdateTenantStatus(ctx.Request.Context(), services.UpdateTenantStatusInput{
		ID:        params.ID,
		NewStatus: requestBody.Status,
	})
	if err != nil {
		switch {
		case errors.Is(err, errs.ErrValidateBadRequest):
			ctx.JSON(400, gin.H{"err": err.Error()})
		case errors.Is(err, errs.ErrTenantNotFound):
			ctx.JSON(404, gin.H{"err": err.Error()})
		case errors.Is(err, errs.ErrInvalidTenantStatusTransition):
			ctx.JSON(409, gin.H{"err": err.Error()})
		default:
			ctx.JSON(500, gin.H{"err": err.Error()})
		}
		return
	}

	ctx.JSON(200, tenant)
}
