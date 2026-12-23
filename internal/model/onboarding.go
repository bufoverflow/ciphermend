package model

// OnboardingProfile returns a new, fixed provider contract for typed reviews.
// Callers must obtain operator acceptance of the standard token-only tariff
// and bounds before enabling paid reviews. Never take the endpoint, rates or
// credential selector from the target repository's configuration.
func OnboardingProfile(provider string) (Profile, error) {
	p := Profile{TokenEnv: "CIPHERMEND_MODEL_KEY", FallbackHeader: "X-Model-Fallback"}
	// Integer nanodollars per token. Reserve the entire prompt and completion
	// allowance, including any thinking tokens. Do not rely on cache discounts.
	rates := ChatPricing{MaxPrompt: 2048, Enforced: true, StandardOnly: true}
	switch provider {
	case "openai":
		// https://developers.openai.com/api/docs/models/gpt-5.4-mini
		p.Adapter = "chat-completions"
		p.URL = "https://api.openai.com/v1/chat/completions"
		p.Name = "gpt-5.4-mini-2026-03-17"
		rates.MaxCompletion = 512
		rates.PromptNanos, rates.CompletionNanos = 750, 4500
		p.Chat = &rates
	case "anthropic":
		// https://platform.claude.com/docs/en/about-claude/pricing
		// Haiku 5.5 uses a pinned, dateless model ID. The short-context
		// tariff applies to requests up to 100,000 input tokens.
		p.Adapter = "anthropic-messages"
		p.URL = "https://api.anthropic.com/v1/messages"
		p.Name = "claude-haiku-5-5"
		rates.MaxCompletion = 2048
		rates.PromptNanos, rates.CompletionNanos = 100, 500
		p.Messages = &MessagesPricing{ChatPricing: rates}
	default:
		return Profile{}, errProfile
	}
	p.MaxCharge, _ = rates.charge(rates.MaxPrompt, rates.MaxCompletion)
	if err := p.Validate(); err != nil {
		return Profile{}, err
	}
	return p, nil
}
