package server

import (
	"context"
	"errors"
	"log"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/irvanmalik48/realm-api/internal/clientip"
	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/ratelimit"
	"github.com/irvanmalik48/realm-api/internal/repository"
	"github.com/irvanmalik48/realm-api/internal/service"
	realmv1 "github.com/irvanmalik48/realm-api/pkg/pb/realm/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var emailRegex = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)

var errTooManyMessages = errors.New("too many contact requests; please try again later")

type ContactServer struct {
	realmv1.UnimplementedContactServiceServer
	contactSvc service.ContactService
	adminRepo  repository.AdminRepository
	limiter    *ratelimit.Limiter
}

// NewContactServer builds the server. limiter should be the one REST uses.
func NewContactServer(contactSvc service.ContactService, adminRepo repository.AdminRepository, limiter *ratelimit.Limiter) *ContactServer {
	return &ContactServer{contactSvc: contactSvc, adminRepo: adminRepo, limiter: limiter}
}

// allow limits messages per visitor when a known app names one. Any other caller counts by
// its own address, with room for a site that forwards messages from several visitors.
func (s *ContactServer) allow(ctx context.Context) error {
	client, _ := clientip.FromContext(ctx)
	if client.App == "" {
		return s.limiter.Guess(errTooManyMessages, ratelimit.Attempt{
			Key: "contact-relay|" + client.Key(), Rule: ratelimit.ContactRelay,
		})
	}
	if wait, ok := s.limiter.Check(client, "", ratelimit.Contact); !ok {
		return &ratelimit.Exceeded{Reason: errTooManyMessages, Wait: wait}
	}
	return nil
}

// senderAddr is the address shown next to the message. The one in the request can be made
// up, so it is only a hint for callers that do not send the client headers yet.
func senderAddr(ctx context.Context, claimed string) string {
	client, _ := clientip.FromContext(ctx)
	if addr := clientip.ParsePeer(claimed); addr.IsValid() && !client.Vouched {
		return addr.String()
	}
	return client.String()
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

	if err := s.allow(ctx); err != nil {
		return nil, err
	}

	if _, err := s.contactSvc.SendMessage(ctx, submission, senderAddr(ctx, req.GetIpAddress()), req.GetUserAgent()); err != nil {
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
