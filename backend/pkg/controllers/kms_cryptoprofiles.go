package controllers

import (
	"errors"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

func (r *kmsHttpRoutes) handleCryptoProfileError(ctx *gin.Context, err error) {
	switch {
	case errors.Is(err, errs.ErrCryptoProfileNotFound):
		ctx.JSON(404, gin.H{"err": err.Error()})
	case errors.Is(err, errs.ErrInvalidCryptoRule), errors.Is(err, errs.ErrValidateBadRequest):
		ctx.JSON(400, gin.H{"err": err.Error()})
	case errors.Is(err, errs.ErrCryptoProfileNameExists), errors.Is(err, errs.ErrCryptoProfileInUse):
		ctx.JSON(409, gin.H{"err": err.Error()})
	default:
		ctx.JSON(500, gin.H{"err": err.Error()})
	}
}

type cryptoProfileURI struct {
	ID string `uri:"id" binding:"required"`
}

func (r *kmsHttpRoutes) GetCryptoProfiles(ctx *gin.Context) {
	queryParams, err := FilterQuery(ctx.Request, resources.CryptoProfileFilterableFields)
	if err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}
	items := []models.CryptoProfile{}
	next, err := r.svc.GetCryptoProfiles(ctx.Request.Context(), services.GetCryptoProfilesInput{
		ListInput: resources.ListInput[models.CryptoProfile]{
			QueryParameters: queryParams,
			ApplyFunc:       func(p models.CryptoProfile) { items = append(items, p) },
		},
	})
	if err != nil {
		r.handleCryptoProfileError(ctx, err)
		return
	}
	ctx.JSON(200, resources.IterableList[models.CryptoProfile]{NextBookmark: next, List: items})
}

func (r *kmsHttpRoutes) GetCryptoProfile(ctx *gin.Context) {
	var params cryptoProfileURI
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}
	p, err := r.svc.GetCryptoProfile(ctx.Request.Context(), services.GetCryptoProfileInput{ID: params.ID})
	if err != nil {
		r.handleCryptoProfileError(ctx, err)
		return
	}
	ctx.JSON(200, p)
}

func (r *kmsHttpRoutes) CreateCryptoProfile(ctx *gin.Context) {
	var body resources.CryptoProfileBody
	if err := ctx.BindJSON(&body); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}
	p, err := r.svc.CreateCryptoProfile(ctx.Request.Context(), services.CreateCryptoProfileInput{
		Name: body.Name, Description: body.Description, AllowedAlgorithms: body.AllowedAlgorithms,
	})
	if err != nil {
		r.handleCryptoProfileError(ctx, err)
		return
	}
	ctx.JSON(201, p)
}

func (r *kmsHttpRoutes) UpdateCryptoProfile(ctx *gin.Context) {
	var params cryptoProfileURI
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}
	var body resources.CryptoProfileBody
	if err := ctx.BindJSON(&body); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}
	p, err := r.svc.UpdateCryptoProfile(ctx.Request.Context(), services.UpdateCryptoProfileInput{
		ID: params.ID, Name: body.Name, Description: body.Description, AllowedAlgorithms: body.AllowedAlgorithms,
	})
	if err != nil {
		r.handleCryptoProfileError(ctx, err)
		return
	}
	ctx.JSON(200, p)
}

func (r *kmsHttpRoutes) DeleteCryptoProfile(ctx *gin.Context) {
	var params cryptoProfileURI
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}
	if err := r.svc.DeleteCryptoProfile(ctx.Request.Context(), services.DeleteCryptoProfileInput{ID: params.ID}); err != nil {
		r.handleCryptoProfileError(ctx, err)
		return
	}
	ctx.JSON(204, gin.H{})
}
