package broker

import (
	"context"
	"strings"
	"sync/atomic"

	transformv1 "github.com/ironsh/iron-proxy/gen/transform/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Service is iron-proxy's TransformService, backed by the current Broker.
type Service struct {
	transformv1.UnimplementedTransformServiceServer
	broker atomic.Pointer[Broker]
}

// NewService serves requests with b until SetBroker replaces it.
func NewService(b *Broker) *Service {
	s := &Service{}
	s.broker.Store(b)
	return s
}

// Broker returns the broker serving requests.
func (s *Service) Broker() *Broker {
	return s.broker.Load()
}

// SetBroker serves new requests with b.
func (s *Service) SetBroker(b *Broker) {
	s.broker.Store(b)
}

// TransformRequest replaces or removes a GitHub request's credentials, or
// rejects it.
func (s *Service) TransformRequest(ctx context.Context, in *transformv1.TransformRequestRequest) (*transformv1.TransformRequestResponse, error) {
	r := in.GetRequest()
	if r == nil {
		return nil, status.Error(codes.InvalidArgument, "no request")
	}
	d := s.Broker().Decide(ctx, Request{
		Host:          r.GetHost(),
		URL:           r.GetUrl(),
		RemoteAddr:    r.GetRemoteAddr(),
		Authorization: authorizationValues(r.GetHeaders()),
	})
	resp := &transformv1.TransformRequestResponse{
		Action:      transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE,
		Annotations: d.Annotations,
	}
	switch d.Action {
	case Ignore:
		return resp, nil
	case Reject:
		return rejectResponse(resp, d.Status, d.Message), nil
	case Strip:
		if len(authorizationValues(r.GetHeaders())) == 0 {
			return resp, nil
		}
	}

	headers := withoutAuthorization(r.GetHeaders())
	if d.Action == Inject {
		headers["Authorization"] = &transformv1.HeaderValues{Values: []string{d.Authorization}}
	}
	if len(headers) == 0 {
		// iron-proxy keeps the original headers when the modified request has
		// none, which would forward the caller's credentials. Refuse instead.
		resp.Annotations["decision"] = "reject"
		resp.Annotations["reason"] = "only_authorization"
		return rejectResponse(resp, 400, "github-app-broker: the request has no headers besides Authorization"), nil
	}
	resp.ModifiedRequest = &transformv1.HttpRequest{Headers: headers}
	return resp, nil
}

// TransformResponse leaves responses alone.
func (s *Service) TransformResponse(context.Context, *transformv1.TransformResponseRequest) (*transformv1.TransformResponseResponse, error) {
	return &transformv1.TransformResponseResponse{Action: transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE}, nil
}

func rejectResponse(resp *transformv1.TransformRequestResponse, status int, msg string) *transformv1.TransformRequestResponse {
	resp.Action = transformv1.TransformAction_TRANSFORM_ACTION_REJECT
	resp.Response = &transformv1.HttpResponse{
		StatusCode: int32(status),
		Headers: map[string]*transformv1.HeaderValues{
			"Content-Type": {Values: []string{"text/plain; charset=utf-8"}},
		},
		Body: []byte(msg + "\n"),
	}
	return resp
}

func authorizationValues(headers map[string]*transformv1.HeaderValues) []string {
	var values []string
	for name, v := range headers {
		if strings.EqualFold(name, "Authorization") {
			values = append(values, v.GetValues()...)
		}
	}
	return values
}

func withoutAuthorization(headers map[string]*transformv1.HeaderValues) map[string]*transformv1.HeaderValues {
	out := make(map[string]*transformv1.HeaderValues, len(headers)+1)
	for name, v := range headers {
		if !strings.EqualFold(name, "Authorization") {
			out[name] = v
		}
	}
	return out
}
