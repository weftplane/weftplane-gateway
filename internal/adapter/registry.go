package adapter

import "net/http"

// Registry is the compiled-in adapter set, keyed by provider name (an
// extension point: adding a provider registers here and is additive
// to C8 — no surface change).
type Registry struct {
	adapters map[string]Adapter
	order    []string
}

// RegistryConfig carries the dial-time injection: the shared HTTP client
// (SSRF-checked, IP-pinned transport), admin-gated base-URL
// overrides (§7.8), and the Azure api-version pin.
type RegistryConfig struct {
	HTTPClient      *http.Client
	BaseURLs        map[string]string // provider → base URL; empty = compiled default
	AzureAPIVersion string
}

// NewRegistry builds the Phase-4 minimum set: Anthropic, OpenAI, Azure
// OpenAI (§5.2).
func NewRegistry(cfg RegistryConfig) *Registry {
	r := &Registry{adapters: map[string]Adapter{}}
	r.register(NewAnthropic(AnthropicConfig{
		BaseURL:    cfg.BaseURLs[ProviderAnthropic],
		HTTPClient: cfg.HTTPClient,
	}))
	r.register(NewOpenAI(OpenAIConfig{
		BaseURL:    cfg.BaseURLs[ProviderOpenAI],
		HTTPClient: cfg.HTTPClient,
	}))
	r.register(NewAzureOpenAI(AzureConfig{
		BaseURL:    cfg.BaseURLs[ProviderAzureOpenAI],
		APIVersion: cfg.AzureAPIVersion,
		HTTPClient: cfg.HTTPClient,
	}))
	return r
}

// Get returns the adapter for a provider name.
func (r *Registry) Get(provider string) (Adapter, bool) {
	a, ok := r.adapters[provider]
	return a, ok
}

// Register adds an adapter (the extension point: additional providers
// are additive and do not change C8's surface). Duplicate registration
// panics — provider names are compile-time constants.
func (r *Registry) Register(a Adapter) { r.register(a) }

// Providers lists registered names in registration order.
func (r *Registry) Providers() []string {
	out := make([]string, len(r.order))
	copy(out, r.order)
	return out
}

func (r *Registry) register(a Adapter) {
	if _, dup := r.adapters[a.Provider()]; dup {
		panic("adapter: duplicate registration: " + a.Provider())
	}
	r.adapters[a.Provider()] = a
	r.order = append(r.order, a.Provider())
}
