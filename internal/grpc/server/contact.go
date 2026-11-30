package server

import (
	"context"
	"log"
	"regexp"
	"strings"

	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/service"
	realmv1 "github.com/irvanmalik48/realm-api/pkg/pb/realm/v1"
	"golang.org/x/time/rate"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var emailRegex = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)

type contactIPLimiter struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

const (
	// A contact limiter refills completely after 10 idle minutes (5 tokens at 1 per 2 minutes),
	// so an entry idle that long is equivalent to a fresh one and can be dropped.
	contactLimiterIdleTTL   = 10 * time.Minute
	contactLimiterSweepGap  = 1 * time.Minute
	contactLimiterMaxTotals = 10000
)

type ContactServer struct {
	realmv1.UnimplementedContactServiceServer
	lastSweep  time.Time
	contactSvc service.ContactService
	adminRepo  repository.AdminRepository
	limiters   map[string]*contactIPLimiter
	mu         sync.Mutex
}

func NewContactServer(contactSvc service.ContactService, adminRepo repository.AdminRepository) *ContactServer {
	return &ContactServer{
		contactSvc: contactSvc,
		adminRepo:  adminRepo,
		limiters:   make(map[string]*contactIPLimiter),
	}
}

func (s *ContactServer) isAllowed(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	// Time-gated sweep keeps the map small without scanning it on every request.
	if now.Sub(s.lastSweep) >= contactLimiterSweepGap {
		s.lastSweep = now
		for k, v := range s.limiters {
			if now.Sub(v.lastSeen) > contactLimiterIdleTTL {
				delete(s.limiters, k)
			}
		}
	}

	entry, exists := s.limiters[ip]
	if !exists {
		// Hard cap: evict the least recently seen entry before adding a new one.
		if len(s.limiters) >= contactLimiterMaxTotals {
			var oldestKey string
			var oldest time.Time
			for k, v := range s.limiters {
				if oldestKey == "" || v.lastSeen.Before(oldest) {
					oldestKey, oldest = k, v.lastSeen
				}
			}
			delete(s.limiters, oldestKey)
		}
		// 5 requests per 10 minutes = 1 token per 2 minutes, burst 5
		lim := rate.NewLimiter(rate.Every(2*time.Minute), 5)
		entry = &contactIPLimiter{limiter: lim, lastSeen: now}
		s.limiters[ip] = entry
	}
	entry.lastSeen = now

	return entry.limiter.Allow()
}

func (s *ContactServer) SendMessage(ctx context.Context, req *realmv1.SendMessageRequest) (*realmv1.SendMessageResponse, error) {
	name := strings.TrimSpace(req.GetName())
	email := strings.TrimSpace(req.GetEmail())
	subject := strings.TrimSpace(req.GetSubject())
	message := strings.TrimSpace(req.GetMessage())
	gotcha := strings.TrimSpace(req.GetGotcha())

	// Honeypot detection
	if gotcha != "" {
		log.Println("[Contact gRPC] Honeypot triggered, dropping submission silently.")
		return &realmv1.SendMessageResponse{
			Status:  "success",
			Message: "Your message has been sent successfully.",
		}, nil
	}

	if name == "" || len(name) < 2 || len(name) > 100 {
		return nil, status.Error(codes.InvalidArgument, "Name must be between 2 and 100 characters")
	}

	if email == "" || !emailRegex.MatchString(email) || len(email) > 254 {
		return nil, status.Error(codes.InvalidArgument, "Invalid email address")
	}

	if subject == "" || len(subject) < 3 || len(subject) > 200 {
		return nil, status.Error(codes.InvalidArgument, "Subject must be between 3 and 200 characters")
	}

	if message == "" || len(message) < 10 || len(message) > 5000 {
		return nil, status.Error(codes.InvalidArgument, "Message must be between 10 and 5000 characters")
	}

	submission := &model.ContactRequest{
		Name:     name,
		Email:    email,
		Subject:  subject,
		Message:  message,
		Honeypot: gotcha,
	}

	ipAddress := req.GetIpAddress()
	if ipAddress == "" {
		ipAddress = "127.0.0.1"
	}

	if !s.isAllowed(ipAddress) {
		return nil, status.Error(codes.ResourceExhausted, "Too many contact requests. Please try again later.")
	}

	userAgent := req.GetUserAgent()

	if _, err := s.contactSvc.SendMessage(ctx, submission, ipAddress, userAgent); err != nil {
		log.Printf("[Contact gRPC] Failed to save message: %v\n", err)
		return nil, status.Error(codes.Internal, "Failed to save message")
	}

	return &realmv1.SendMessageResponse{
		Status:  "success",
		Message: "Your message has been sent successfully.",
	}, nil
}

func (s *ContactServer) ListSubmissions(ctx context.Context, req *realmv1.ListSubmissionsRequest) (*realmv1.ListSubmissionsResponse, error) {
	if err := Authorize(ctx, s.adminRepo, "messages:read", "messages:delete"); err != nil {
		return nil, err
	}
	submissions, total, err := s.contactSvc.ListSubmissions(ctx, int(req.GetLimit()), int(req.GetOffset()), req.GetSearch())
	if err != nil {
		return nil, internalStatus("Failed to list submissions", err)
	}

	pbSubmissions := make([]*realmv1.ContactSubmission, 0, len(submissions))
	for _, sub := range submissions {
		pbSubmissions = append(pbSubmissions, &realmv1.ContactSubmission{
			Id:        sub.ID.String(),
			Name:      sub.Name,
			Email:     sub.Email,
			Subject:   sub.Subject,
			Message:   sub.Message,
			IpAddress: sub.IPAddress,
			UserAgent: sub.UserAgent,
			CreatedAt: sub.CreatedAt.Format(time.RFC3339),
		})
	}

	return &realmv1.ListSubmissionsResponse{
		Total:       int32(total),
		Submissions: pbSubmissions,
	}, nil
}

func (s *ContactServer) DeleteSubmission(ctx context.Context, req *realmv1.DeleteSubmissionRequest) (*realmv1.DeleteSubmissionResponse, error) {
	if err := Authorize(ctx, s.adminRepo, "messages:delete"); err != nil {
		return nil, err
	}
	id, err := uuid.Parse(req.GetId())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "Invalid submission ID format")
	}

	if err := s.contactSvc.DeleteSubmission(ctx, id); err != nil {
		return nil, internalStatus("Failed to delete submission", err)
	}

	return &realmv1.DeleteSubmissionResponse{
		Status:  "success",
		Message: "Submission deleted successfully",
	}, nil
}
