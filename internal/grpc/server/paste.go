package server

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/grpc/interceptors"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/service"
	realmv1 "github.com/irvanmalik48/realm-api/pkg/pb/realm/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type PasteServer struct {
	realmv1.UnimplementedPasteServiceServer
	pasteSvc  service.PasteService
	adminRepo repository.AdminRepository
}

func NewPasteServer(pasteSvc service.PasteService, adminRepo repository.AdminRepository) *PasteServer {
	return &PasteServer{
		pasteSvc:  pasteSvc,
		adminRepo: adminRepo,
	}
}

// isRefusal reports whether the error interceptor has its own answer for err.
func isRefusal(err error) bool {
	var exceeded *ratelimit.Exceeded
	return errors.As(err, &exceeded) || errors.Is(err, service.ErrBusy)
}

func mapPasteToProto(p *model.Paste) *realmv1.Paste {
	if p == nil {
		return nil
	}
	var expiresAtStr *string
	if p.ExpiresAt != nil {
		s := p.ExpiresAt.Format(time.RFC3339)
		expiresAtStr = &s
	}
	var userIDStr *string
	if p.UserID != nil {
		s := p.UserID.String()
		userIDStr = &s
	}

	return &realmv1.Paste{
		Id:            p.ID.String(),
		Slug:          p.Slug,
		Title:         p.Title,
		Content:       p.Content,
		Syntax:        p.Syntax,
		Views:         int32(p.Views),
		IsPublic:      p.IsPublic,
		IsEncrypted:   p.IsEncrypted,
		UserId:        userIDStr,
		ExpiresAt:     expiresAtStr,
		CreatedAt:     p.CreatedAt.Format(time.RFC3339),
		UpdatedAt:     p.UpdatedAt.Format(time.RFC3339),
		BurnAfterRead: p.BurnAfterRead,
		Size:          int32(p.Size),
	}
}

func mapPasteSummaryToProto(p *model.PasteSummaryDTO) *realmv1.PasteSummary {
	if p == nil {
		return nil
	}
	var expiresAtStr *string
	if p.ExpiresAt != nil {
		s := p.ExpiresAt.Format(time.RFC3339)
		expiresAtStr = &s
	}
	var userIDStr *string
	if p.UserID != nil {
		s := p.UserID.String()
		userIDStr = &s
	}

	return &realmv1.PasteSummary{
		Id:          p.ID.String(),
		Slug:        p.Slug,
		Title:       p.Title,
		Syntax:      p.Syntax,
		Views:       int32(p.Views),
		Size:        int32(p.Size),
		IsPublic:    p.IsPublic,
		IsEncrypted: p.IsEncrypted,
		UserId:      userIDStr,
		ExpiresAt:   expiresAtStr,
		CreatedAt:   p.CreatedAt.Format(time.RFC3339),
		UpdatedAt:   p.UpdatedAt.Format(time.RFC3339),
	}
}

func (s *PasteServer) CreatePaste(ctx context.Context, req *realmv1.CreatePasteRequest) (*realmv1.Paste, error) {
	if req.GetContent() == "" {
		return nil, status.Error(codes.InvalidArgument, "Content is required and cannot be empty")
	}

	var userID *uuid.UUID
	if id, ok := interceptors.GetUserID(ctx); ok {
		userID = &id
	}

	var expiresAt *time.Time
	if req.ExpiresAt != nil && *req.ExpiresAt != "" {
		t, err := time.Parse(time.RFC3339, *req.ExpiresAt)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, "expires_at must be an RFC 3339 timestamp")
		}
		expiresAt = &t
	}

	createReq := &model.CreatePasteRequest{
		Title:     req.GetTitle(),
		Content:   req.GetContent(),
		Syntax:    req.GetSyntax(),
		Password:  req.GetPassword(),
		IsPublic:  req.IsPublic,
		ExpiresAt: expiresAt,
		TTL:       req.GetTtl(),
	}
	if req.GetBurnAfterRead() {
		burn := true
		createReq.BurnAfterRead = &burn
	}

	created, err := s.pasteSvc.CreatePaste(ctx, createReq, userID)
	if err != nil {
		if isRefusal(err) {
			return nil, err
		}
		if service.IsPasteInputError(err) || errors.Is(err, service.ErrPasteTooLarge) {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		return nil, internalStatus("Failed to create paste", err)
	}

	return mapPasteToProto(created), nil
}

func (s *PasteServer) GetPaste(ctx context.Context, req *realmv1.GetPasteRequest) (*realmv1.Paste, error) {
	slug := req.GetSlug()
	if slug == "" {
		return nil, status.Error(codes.InvalidArgument, "Slug is required")
	}

	read := s.pasteSvc.GetPasteBySlug
	if req.GetHoldBurn() {
		read = s.pasteSvc.PreviewPaste
	}
	p, err := read(ctx, slug, req.GetPassword())
	if err != nil {
		if isRefusal(err) {
			return nil, err
		}
		if errors.Is(err, repository.ErrPasteNotFound) {
			return nil, status.Error(codes.NotFound, "Paste not found")
		}
		if errors.Is(err, repository.ErrPasteExpired) {
			return nil, status.Error(codes.NotFound, "Paste has expired")
		}
		if errors.Is(err, service.ErrInvalidPassword) {
			return nil, status.Error(codes.Unauthenticated, "Invalid paste password")
		}
		return nil, internalStatus("Failed to get paste", err)
	}

	return mapPasteToProto(p), nil
}

func (s *PasteServer) GetRawPaste(ctx context.Context, req *realmv1.GetRawPasteRequest) (*realmv1.GetRawPasteResponse, error) {
	slug := req.GetSlug()
	if slug == "" {
		return nil, status.Error(codes.InvalidArgument, "Slug is required")
	}

	content, err := s.pasteSvc.GetRawContent(ctx, slug, req.GetPassword())
	if err != nil {
		if isRefusal(err) {
			return nil, err
		}
		if errors.Is(err, repository.ErrPasteNotFound) {
			return nil, status.Error(codes.NotFound, "Paste not found")
		}
		if errors.Is(err, repository.ErrPasteExpired) {
			return nil, status.Error(codes.NotFound, "Paste has expired")
		}
		if errors.Is(err, service.ErrPasswordRequired) {
			return nil, status.Error(codes.Unauthenticated, "Password required to view this paste")
		}
		if errors.Is(err, service.ErrInvalidPassword) {
			return nil, status.Error(codes.Unauthenticated, "Invalid paste password")
		}
		return nil, internalStatus("Failed to get raw paste", err)
	}

	return &realmv1.GetRawPasteResponse{Content: content}, nil
}

func (s *PasteServer) ListPastes(ctx context.Context, req *realmv1.ListPastesRequest) (*realmv1.ListPastesResponse, error) {
	limit := int(req.GetLimit())
	offset := int(req.GetOffset())

	var userID *uuid.UUID
	if id, ok := interceptors.GetUserID(ctx); ok {
		userID = &id
	}

	// Signed-in users list their own pastes. Everyone else sees public ones, unless their API
	// token may read all of them.
	publicOnly := req.IsPublicOnly
	if userID == nil {
		if err := Authorize(ctx, s.adminRepo, "pastes:read", "pastes:delete"); err != nil {
			onlyPublic := true
			publicOnly = &onlyPublic
		}
	}

	res, err := s.pasteSvc.ListPastes(ctx, req.GetSearch(), req.GetSyntax(), publicOnly, userID, limit, offset)
	if err != nil {
		return nil, internalStatus("Failed to list pastes", err)
	}

	protoPastes := make([]*realmv1.PasteSummary, len(res.Pastes))
	for i := range res.Pastes {
		protoPastes[i] = mapPasteSummaryToProto(&res.Pastes[i])
	}

	return &realmv1.ListPastesResponse{
		Pastes: protoPastes,
		Total:  int32(res.Total),
	}, nil
}

func (s *PasteServer) DeletePaste(ctx context.Context, req *realmv1.DeletePasteRequest) (*realmv1.DeletePasteResponse, error) {
	if err := Authorize(ctx, s.adminRepo, "pastes:delete"); err != nil {
		return nil, err
	}

	slug := req.GetSlug()
	if slug == "" {
		return nil, status.Error(codes.InvalidArgument, "Slug is required")
	}

	if err := s.pasteSvc.DeletePaste(ctx, slug); err != nil {
		if errors.Is(err, repository.ErrPasteNotFound) {
			return nil, status.Error(codes.NotFound, "Paste not found")
		}
		return nil, internalStatus("Failed to delete paste", err)
	}

	return &realmv1.DeletePasteResponse{
		Status:  "success",
		Message: "Paste deleted successfully",
	}, nil
}
