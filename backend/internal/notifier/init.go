package notifier

// DefaultRegistry creates a Registry pre-populated with all built-in notifier
// implementations.
func DefaultRegistry() *Registry {
	r := NewRegistry()
	r.Register(&EmailNotifier{})
	r.Register(&WebhookNotifier{})
	r.Register(&SlackNotifier{})
	r.Register(&DiscordNotifier{})
	r.Register(&TelegramNotifier{})
	r.Register(&LINENotifier{})
	r.Register(&TeamsNotifier{})
	return r
}
