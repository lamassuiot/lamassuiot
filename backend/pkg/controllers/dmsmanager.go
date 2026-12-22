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

type dmsManagerHttpRoutes struct {
	svc services.DMSManagerService
}

type uriDMSIDParam struct {
	ID string `uri:"id" binding:"required"`
}

func NewDMSManagerHttpRoutes(svc services.DMSManagerService) *dmsManagerHttpRoutes {
	return &dmsManagerHttpRoutes{
		svc: svc,
	}
}

func (r *dmsManagerHttpRoutes) GetStats(ctx *gin.Context) {
	queryParams, err := corequery.FilterQuery(ctx.Request, resources.DMSFilterableFields)
	if err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	stats, err := r.svc.GetDMSStats(ctx.Request.Context(), services.GetDMSStatsInput{
		QueryParameters: queryParams,
	})

	if err != nil {
		ctx.JSON(500, err)
		return
	}

	ctx.JSON(200, stats)
}

func (r *dmsManagerHttpRoutes) GetAllDMSs(ctx *gin.Context) {
	queryParams, err := corequery.FilterQuery(ctx.Request, resources.DMSFilterableFields)
	if err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	dmss := []models.DMS{}
	nextBookmark, err := r.svc.GetAll(ctx.Request.Context(), services.GetAllInput{
		ListInput: resources.ListInput[models.DMS]{
			QueryParameters: queryParams,
			ExhaustiveRun:   false,
			ApplyFunc: func(dms models.DMS) {
				dmss = append(dmss, dms)
			},
		},
	})

	if err != nil {
		ctx.JSON(500, err)
		return
	}

	ctx.JSON(200, resources.GetDMSsResponse{
		IterableList: resources.IterableList[models.DMS]{
			NextBookmark: nextBookmark,
			List:         dmss,
		},
	})
}

func (r *dmsManagerHttpRoutes) GetDMSByID(ctx *gin.Context) {

	var params uriDMSIDParam
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	dms, err := r.svc.GetDMSByID(ctx.Request.Context(), services.GetDMSByIDInput{
		ID: params.ID,
	})
	if err != nil {
		ctx.JSON(500, err)
		return
	}

	ctx.JSON(200, dms)
}

func (r *dmsManagerHttpRoutes) CreateDMS(ctx *gin.Context) {
	var requestBody resources.CreateDMSBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.AbortWithStatusJSON(400, gin.H{"err": err.Error()})
		return
	}

	input := services.CreateDMSInput{
		ID:       requestBody.ID,
		Metadata: requestBody.Metadata,
		Name:     requestBody.Name,
		Settings: requestBody.Settings,
	}

	dms, err := r.svc.CreateDMS(ctx.Request.Context(), input)
	if err != nil {
		switch {
		case errors.Is(err, errs.ErrValidateBadRequest):
			ctx.AbortWithStatusJSON(400, gin.H{"err": err.Error()})
		case errors.Is(err, errs.ErrDMSAlreadyExists):
			ctx.AbortWithStatusJSON(409, gin.H{"err": err.Error()})
		default:
			ctx.AbortWithStatusJSON(500, gin.H{"err": err.Error()})
		}
		return
	}

	ctx.JSON(201, dms)
}

func (r *dmsManagerHttpRoutes) UpdateDMS(ctx *gin.Context) {

	var params uriDMSIDParam
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	var requestBody resources.UpdateDMSBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	dms, err := r.svc.UpdateDMS(ctx.Request.Context(), services.UpdateDMSInput{
		ID:       params.ID,
		Name:     requestBody.Name,
		Metadata: requestBody.Metadata,
		Settings: requestBody.Settings,
	})
	if err != nil {
		switch {
		case errors.Is(err, errs.ErrValidateBadRequest):
			ctx.JSON(400, gin.H{"err": err.Error()})
		default:
			ctx.JSON(500, gin.H{"err": err.Error()})
		}
		return
	}

	ctx.JSON(200, dms)
}

func (r *dmsManagerHttpRoutes) UpdateDMSMetadata(ctx *gin.Context) {
	var params uriDMSIDParam
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	var requestBody resources.UpdateDMSMetadataBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	output, err := r.svc.UpdateDMSMetadata(ctx.Request.Context(), services.UpdateDMSMetadataInput{
		ID:      params.ID,
		Patches: requestBody.Patches,
	})
	if err != nil {
		ctx.JSON(500, gin.H{"err": err.Error()})
		return
	}

	ctx.JSON(200, output)
}

func (r *dmsManagerHttpRoutes) DeleteDMS(ctx *gin.Context) {

	var params uriDMSIDParam
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	err := r.svc.DeleteDMS(ctx.Request.Context(), services.DeleteDMSInput{
		ID: params.ID,
	})

	if err != nil {
		switch err {
		case errs.ErrDMSNotFound:
			ctx.JSON(404, gin.H{"err": err.Error()})
		case errs.ErrValidateBadRequest:
			ctx.JSON(400, gin.H{"err": err.Error()})
		default:
			ctx.JSON(500, gin.H{"err": err.Error()})
		}

		return
	}

	ctx.Status(204)
}

func (r *dmsManagerHttpRoutes) BindIdentityToDevice(ctx *gin.Context) {
	var requestBody resources.BindIdentityToDeviceBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	bind, err := r.svc.BindIdentityToDevice(ctx.Request.Context(), services.BindIdentityToDeviceInput{
		DeviceID:                requestBody.DeviceID,
		CertificateSerialNumber: requestBody.CertificateSerialNumber,
		BindMode:                models.DeviceEventType(requestBody.BindMode),
	})
	if err != nil {
		if errors.Is(err, errs.ErrValidateBadRequest) {
			ctx.JSON(400, gin.H{"err": err.Error()})
			return
		}
		ctx.JSON(500, err)
		return
	}

	ctx.JSON(200, bind)
}
