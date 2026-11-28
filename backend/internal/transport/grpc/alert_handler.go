package grpctransport

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/structpb"

	secrav2 "github.com/ChangChunCheng/secra/api/gen/v2"
	"github.com/ChangChunCheng/secra/internal/auth"
	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/service"
)

// AlertHandler implements secrav2.AlertServiceServer backed by service.AlertService.
type AlertHandler struct {
	secrav2.UnimplementedAlertServiceServer
	alertSvc *service.AlertService
}

// NewAlertHandler constructs a gRPC AlertService handler.
func NewAlertHandler(alertSvc *service.AlertService) *AlertHandler {
	return &AlertHandler{alertSvc: alertSvc}
}

func (h *AlertHandler) CreateNotificationChannel(ctx context.Context, req *secrav2.CreateNotificationChannelRequest) (*secrav2.CreateNotificationChannelResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.alertSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}
	chType, err := ChannelTypeFromProto(req.GetChannelType())
	if err != nil {
		return nil, MapDomainError(err)
	}

	var cfg map[string]any
	if req.GetConfig() != nil {
		cfg = req.GetConfig().AsMap()
	}

	ch, err := h.alertSvc.CreateNotificationChannel(ctx, service.CreateNotificationChannelInput{
		TeamID:      teamID,
		Name:        req.GetName(),
		ChannelType: chType,
		Config:      cfg,
		Enabled:     req.GetEnabled(),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.CreateNotificationChannelResponse{
		Channel: NotificationChannelToProto(ch),
	}, nil
}

func (h *AlertHandler) ListNotificationChannels(ctx context.Context, req *secrav2.ListNotificationChannelsRequest) (*secrav2.ListNotificationChannelsResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.alertSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}
	chType, err := ChannelTypeFromProto(req.GetChannelType())
	if err != nil {
		return nil, MapDomainError(err)
	}

	items, page, err := h.alertSvc.ListNotificationChannels(ctx, domain.ChannelFilter{
		TeamID:      teamID,
		ChannelType: chType,
		Page:        pageRequestFromProto(req.GetPage()),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}

	pbChannels := make([]*secrav2.NotificationChannel, 0, len(items))
	for _, ch := range items {
		pbChannels = append(pbChannels, NotificationChannelToProto(ch))
	}
	return &secrav2.ListNotificationChannelsResponse{
		Channels: pbChannels,
		Page:     pageResponseToProto(page),
	}, nil
}

func (h *AlertHandler) UpdateNotificationChannel(ctx context.Context, req *secrav2.UpdateNotificationChannelRequest) (*secrav2.UpdateNotificationChannelResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.alertSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}
	channelID, err := parseRequiredUUID(req.GetId(), "id")
	if err != nil {
		return nil, MapDomainError(err)
	}

	var cfg map[string]any
	if req.GetConfig() != nil {
		cfg = req.GetConfig().AsMap()
	}

	ch, err := h.alertSvc.UpdateNotificationChannel(ctx, service.UpdateNotificationChannelInput{
		TeamID:    teamID,
		ChannelID: channelID,
		Name:      req.Name,
		Config:    cfg,
		Enabled:   req.Enabled,
	})
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.UpdateNotificationChannelResponse{
		Channel: NotificationChannelToProto(ch),
	}, nil
}

func (h *AlertHandler) DeleteNotificationChannel(ctx context.Context, req *secrav2.DeleteNotificationChannelRequest) (*secrav2.DeleteNotificationChannelResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.alertSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}
	channelID, err := parseRequiredUUID(req.GetId(), "id")
	if err != nil {
		return nil, MapDomainError(err)
	}

	if err := h.alertSvc.DeleteNotificationChannel(ctx, teamID, channelID); err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.DeleteNotificationChannelResponse{Deleted: true}, nil
}

func (h *AlertHandler) TestNotificationChannel(ctx context.Context, req *secrav2.TestNotificationChannelRequest) (*secrav2.TestNotificationChannelResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.alertSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}
	channelID, err := parseRequiredUUID(req.GetId(), "id")
	if err != nil {
		return nil, MapDomainError(err)
	}

	res, err := h.alertSvc.TestNotificationChannel(ctx, teamID, channelID, req.GetMessage())
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.TestNotificationChannelResponse{
		Success:   res.Success,
		Message:   res.Message,
		LatencyMs: res.LatencyMS,
	}, nil
}

func (h *AlertHandler) CreateAlertRule(ctx context.Context, req *secrav2.CreateAlertRuleRequest) (*secrav2.CreateAlertRuleResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.alertSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}
	mode, err := DeliveryModeFromProto(req.GetDeliveryMode())
	if err != nil {
		return nil, MapDomainError(err)
	}
	channelIDs, err := parseUUIDSlice(req.GetChannelIds(), "channel_ids")
	if err != nil {
		return nil, MapDomainError(err)
	}

	rule, err := h.alertSvc.CreateAlertRule(ctx, service.CreateAlertRuleInput{
		TeamID:       teamID,
		Name:         req.GetName(),
		Conditions:   AlertRuleConditionsFromProto(req.GetConditions()),
		ChannelIDs:   channelIDs,
		DeliveryMode: mode,
		DigestCron:   req.GetDigestCron(),
		Timezone:     req.GetTimezone(),
		Enabled:      req.GetEnabled(),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.CreateAlertRuleResponse{
		Rule: AlertRuleToProto(rule),
	}, nil
}

func (h *AlertHandler) ListAlertRules(ctx context.Context, req *secrav2.ListAlertRulesRequest) (*secrav2.ListAlertRulesResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.alertSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}

	rules, page, err := h.alertSvc.ListAlertRules(ctx, domain.AlertRuleFilter{
		TeamID:  teamID,
		Enabled: req.Enabled,
		Page:    pageRequestFromProto(req.GetPage()),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}

	pbRules := make([]*secrav2.AlertRule, 0, len(rules))
	for _, r := range rules {
		pbRules = append(pbRules, AlertRuleToProto(r))
	}
	return &secrav2.ListAlertRulesResponse{
		Rules: pbRules,
		Page:  pageResponseToProto(page),
	}, nil
}

func (h *AlertHandler) UpdateAlertRule(ctx context.Context, req *secrav2.UpdateAlertRuleRequest) (*secrav2.UpdateAlertRuleResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.alertSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}
	ruleID, err := parseRequiredUUID(req.GetId(), "id")
	if err != nil {
		return nil, MapDomainError(err)
	}
	channelIDs, err := parseUUIDSlice(req.GetChannelIds(), "channel_ids")
	if err != nil {
		return nil, MapDomainError(err)
	}

	var condPtr *domain.AlertRuleConditions
	if req.GetConditions() != nil {
		c := AlertRuleConditionsFromProto(req.GetConditions())
		condPtr = &c
	}

	var modePtr *domain.DeliveryMode
	if req.DeliveryMode != nil {
		m, err := DeliveryModeFromProto(*req.DeliveryMode)
		if err != nil {
			return nil, MapDomainError(err)
		}
		if m != "" {
			modePtr = &m
		}
	}

	rule, err := h.alertSvc.UpdateAlertRule(ctx, service.UpdateAlertRuleInput{
		TeamID:            teamID,
		RuleID:            ruleID,
		Name:              req.Name,
		Conditions:        condPtr,
		ChannelIDs:        channelIDs,
		ReplaceChannelIDs: req.GetReplaceChannelIds(),
		DeliveryMode:      modePtr,
		DigestCron:        req.DigestCron,
		Timezone:          req.Timezone,
		Enabled:           req.Enabled,
	})
	if err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.UpdateAlertRuleResponse{
		Rule: AlertRuleToProto(rule),
	}, nil
}

func (h *AlertHandler) DeleteAlertRule(ctx context.Context, req *secrav2.DeleteAlertRuleRequest) (*secrav2.DeleteAlertRuleResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.alertSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}
	ruleID, err := parseRequiredUUID(req.GetId(), "id")
	if err != nil {
		return nil, MapDomainError(err)
	}

	if err := h.alertSvc.DeleteAlertRule(ctx, teamID, ruleID); err != nil {
		return nil, MapDomainError(err)
	}
	return &secrav2.DeleteAlertRuleResponse{Deleted: true}, nil
}

func (h *AlertHandler) ListAlertDeliveries(ctx context.Context, req *secrav2.ListAlertDeliveriesRequest) (*secrav2.ListAlertDeliveriesResponse, error) {
	if _, ok := auth.PrincipalFromContext(ctx); !ok {
		return nil, MapDomainError(domain.ErrUnauthorized)
	}
	if req == nil {
		return nil, MapDomainError(fmt.Errorf("%w: request is required", domain.ErrInvalidInput))
	}

	teamID, err := h.alertSvc.ResolveTeamID(ctx, req.GetTeamId())
	if err != nil {
		return nil, MapDomainError(err)
	}
	ruleID, err := parseOptionalUUID(req.GetAlertRuleId(), "alert_rule_id")
	if err != nil {
		return nil, MapDomainError(err)
	}
	channelID, err := parseOptionalUUID(req.GetChannelId(), "channel_id")
	if err != nil {
		return nil, MapDomainError(err)
	}

	views, page, err := h.alertSvc.ListAlertDeliveries(ctx, domain.AlertDeliveryFilter{
		TeamID:      teamID,
		AlertRuleID: ruleID,
		ChannelID:   channelID,
		Status:      domain.DeliveryStatus(strings.ToLower(strings.TrimSpace(req.GetStatus()))),
		Page:        pageRequestFromProto(req.GetPage()),
	})
	if err != nil {
		return nil, MapDomainError(err)
	}

	pbDeliveries := make([]*secrav2.AlertDelivery, 0, len(views))
	for _, v := range views {
		pbDeliveries = append(pbDeliveries, AlertDeliveryToProto(v))
	}
	return &secrav2.ListAlertDeliveriesResponse{
		Deliveries: pbDeliveries,
		Page:       pageResponseToProto(page),
	}, nil
}

// --- Protobuf Converters ---

// ChannelTypeFromProto maps secrav2.ChannelType to domain.ChannelType.
func ChannelTypeFromProto(t secrav2.ChannelType) (domain.ChannelType, error) {
	switch t {
	case secrav2.ChannelType_CHANNEL_TYPE_UNSPECIFIED:
		return "", nil
	case secrav2.ChannelType_CHANNEL_TYPE_EMAIL:
		return domain.ChannelTypeEmail, nil
	case secrav2.ChannelType_CHANNEL_TYPE_SLACK:
		return domain.ChannelTypeSlack, nil
	case secrav2.ChannelType_CHANNEL_TYPE_TEAMS:
		return domain.ChannelTypeTeams, nil
	case secrav2.ChannelType_CHANNEL_TYPE_DISCORD:
		return domain.ChannelTypeDiscord, nil
	case secrav2.ChannelType_CHANNEL_TYPE_WEBHOOK:
		return domain.ChannelTypeWebhook, nil
	default:
		return "", fmt.Errorf("%w: unsupported channel_type %v", domain.ErrInvalidInput, t)
	}
}

// ChannelTypeToProto maps domain.ChannelType to secrav2.ChannelType.
func ChannelTypeToProto(t domain.ChannelType) secrav2.ChannelType {
	switch t {
	case domain.ChannelTypeEmail:
		return secrav2.ChannelType_CHANNEL_TYPE_EMAIL
	case domain.ChannelTypeSlack:
		return secrav2.ChannelType_CHANNEL_TYPE_SLACK
	case domain.ChannelTypeTeams:
		return secrav2.ChannelType_CHANNEL_TYPE_TEAMS
	case domain.ChannelTypeDiscord:
		return secrav2.ChannelType_CHANNEL_TYPE_DISCORD
	case domain.ChannelTypeWebhook:
		return secrav2.ChannelType_CHANNEL_TYPE_WEBHOOK
	default:
		return secrav2.ChannelType_CHANNEL_TYPE_UNSPECIFIED
	}
}

// DeliveryModeFromProto maps secrav2.DeliveryMode to domain.DeliveryMode.
func DeliveryModeFromProto(m secrav2.DeliveryMode) (domain.DeliveryMode, error) {
	switch m {
	case secrav2.DeliveryMode_DELIVERY_MODE_UNSPECIFIED:
		return "", nil
	case secrav2.DeliveryMode_DELIVERY_MODE_IMMEDIATE:
		return domain.DeliveryModeImmediate, nil
	case secrav2.DeliveryMode_DELIVERY_MODE_DIGEST:
		return domain.DeliveryModeDigest, nil
	default:
		return "", fmt.Errorf("%w: unsupported delivery_mode %v", domain.ErrInvalidInput, m)
	}
}

// DeliveryModeToProto maps domain.DeliveryMode to secrav2.DeliveryMode.
func DeliveryModeToProto(m domain.DeliveryMode) secrav2.DeliveryMode {
	switch m {
	case domain.DeliveryModeImmediate:
		return secrav2.DeliveryMode_DELIVERY_MODE_IMMEDIATE
	case domain.DeliveryModeDigest:
		return secrav2.DeliveryMode_DELIVERY_MODE_DIGEST
	default:
		return secrav2.DeliveryMode_DELIVERY_MODE_UNSPECIFIED
	}
}

// NotificationChannelToProto converts domain.NotificationChannel to Protobuf.
func NotificationChannelToProto(ch *domain.NotificationChannel) *secrav2.NotificationChannel {
	if ch == nil {
		return nil
	}
	out := &secrav2.NotificationChannel{
		Id:          ch.ID.String(),
		TeamId:      ch.TeamID.String(),
		Name:        ch.Name,
		ChannelType: ChannelTypeToProto(ch.ChannelType),
		Enabled:     ch.Enabled,
		CreatedAt:   timestampToProto(ch.CreatedAt),
		UpdatedAt:   timestampToProto(ch.UpdatedAt),
	}
	if len(ch.ConfigEncrypted) > 0 {
		if st, err := structpb.NewStruct(normalizeStructMap(ch.ConfigEncrypted)); err == nil {
			out.Config = st
		}
	}
	return out
}

// AlertRuleConditionsFromProto converts secrav2.AlertRuleConditions to domain.AlertRuleConditions.
func AlertRuleConditionsFromProto(pb *secrav2.AlertRuleConditions) domain.AlertRuleConditions {
	if pb == nil {
		return domain.AlertRuleConditions{}
	}
	return domain.AlertRuleConditions{
		MatchTeamAssets:    pb.GetMatchTeamAssets(),
		MinMatchConfidence: matchConfidenceFromProto(pb.GetMinMatchConfidence()),
		MinSeverity:        severityFromProto(pb.GetMinSeverity()),
		KEVOnly:            pb.GetKevOnly(),
		Regions:            append([]string(nil), pb.GetRegions()...),
		SourceSlugs:        append([]string(nil), pb.GetSourceSlugs()...),
		IncludePreCVE:      pb.GetIncludePreCve(),
	}
}

// AlertRuleConditionsToProto converts domain.AlertRuleConditions to Protobuf.
func AlertRuleConditionsToProto(c domain.AlertRuleConditions) *secrav2.AlertRuleConditions {
	return &secrav2.AlertRuleConditions{
		MatchTeamAssets:    c.MatchTeamAssets,
		MinMatchConfidence: matchConfidenceToProto(c.MinMatchConfidence),
		MinSeverity:        severityToProto(c.MinSeverity),
		KevOnly:            c.KEVOnly,
		Regions:            append([]string(nil), c.Regions...),
		SourceSlugs:        append([]string(nil), c.SourceSlugs...),
		IncludePreCve:      c.IncludePreCVE,
	}
}

// AlertRuleToProto converts domain.AlertRule to Protobuf.
func AlertRuleToProto(r *domain.AlertRule) *secrav2.AlertRule {
	if r == nil {
		return nil
	}
	chIDs := make([]string, 0, len(r.ChannelIDs))
	for _, id := range r.ChannelIDs {
		chIDs = append(chIDs, id.String())
	}
	return &secrav2.AlertRule{
		Id:           r.ID.String(),
		TeamId:       r.TeamID.String(),
		Name:         r.Name,
		Conditions:   AlertRuleConditionsToProto(r.Conditions),
		ChannelIds:   chIDs,
		DeliveryMode: DeliveryModeToProto(r.DeliveryMode),
		DigestCron:   r.DigestCron,
		Timezone:     r.Timezone,
		Enabled:      r.Enabled,
		CreatedAt:    timestampToProto(r.CreatedAt),
		UpdatedAt:    timestampToProto(r.UpdatedAt),
	}
}

// AlertDeliveryToProto converts domain.AlertDeliveryView to Protobuf.
func AlertDeliveryToProto(d *domain.AlertDeliveryView) *secrav2.AlertDelivery {
	if d == nil {
		return nil
	}
	return &secrav2.AlertDelivery{
		Id:            d.ID.String(),
		AlertRuleId:   d.AlertRuleID.String(),
		AlertRuleName: d.AlertRuleName,
		ChannelId:     d.ChannelID.String(),
		ChannelName:   d.ChannelName,
		ChannelType:   ChannelTypeToProto(d.ChannelType),
		DedupKey:      d.DedupKey,
		Status:        string(d.Status),
		AttemptCount:  int32(d.AttemptCount),
		LastError:     d.LastError,
		SentAt:        timestampPtrToProto(d.SentAt),
		CreatedAt:     timestampToProto(d.CreatedAt),
	}
}

func parseUUIDSlice(raw []string, fieldName string) ([]uuid.UUID, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]uuid.UUID, 0, len(raw))
	for _, item := range raw {
		id, err := parseRequiredUUID(item, fieldName)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}
