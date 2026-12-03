package adapter

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// AzureConfig pins the compiled-in endpoint shape for Azure OpenAI.
// BaseURL is the resource endpoint (https://{resource}.openai.azure.com).
// Azure's model dimension is the caller's deployment name (the release's
// ModelConfig.model per kagent §5.3); the api-version pin is
// admin-overridable and re-pinned per release.
type AzureConfig struct {
	BaseURL    string
	APIVersion string
	HTTPClient *http.Client
}

const azureDefaultAPIVersion = "2024-10-01-preview"

// AzureOpenAIAdapter speaks the Azure OpenAI wire format: OpenAI's
// chat-completions shape over a deployment-scoped URL with api-key auth.
type AzureOpenAIAdapter struct {
	*OpenAIAdapter
	base       string
	apiVersion string
}

// NewAzureOpenAI builds the adapter; empty config fields take compiled
// defaults.
func NewAzureOpenAI(cfg AzureConfig) *AzureOpenAIAdapter {
	client := cfg.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	av := cfg.APIVersion
	if av == "" {
		av = azureDefaultAPIVersion
	}
	return &AzureOpenAIAdapter{
		OpenAIAdapter: NewOpenAI(OpenAIConfig{HTTPClient: client}),
		base:          strings.TrimRight(cfg.BaseURL, "/"),
		apiVersion:    av,
	}
}

// Provider implements Adapter.
func (a *AzureOpenAIAdapter) Provider() string { return ProviderAzureOpenAI }

// Shape implements Adapter: the routed model names the deployment.
func (a *AzureOpenAIAdapter) Shape(ctx context.Context, n *NeutralRequest, m ModelRef, stream bool) (*Request, error) {
	req, err := a.OpenAIAdapter.Shape(ctx, n, m, stream)
	if err != nil {
		return nil, err
	}
	q := url.Values{"api-version": []string{a.apiVersion}}
	req.URL = a.deploymentURL(m.Model) + "?" + q.Encode()
	return req, nil
}

// ShapePassthrough implements Adapter: the deployment rides the caller
// path (openai/deployments/{deployment}/chat/completions); a caller
// api-version query is honored as the per-release pin, else the compiled
// default applies.
func (a *AzureOpenAIAdapter) ShapePassthrough(_ context.Context, providerPath, query string, body []byte, stream bool) (*Request, error) {
	const prefix = "openai/deployments/"
	const suffix = "/chat/completions"
	if !strings.HasPrefix(providerPath, prefix) || !strings.HasSuffix(providerPath, suffix) {
		return nil, fmt.Errorf("azure-openai: passthrough path %q: %w", providerPath, ErrUnshappable)
	}
	deployment := strings.TrimSuffix(strings.TrimPrefix(providerPath, prefix), suffix)
	if deployment == "" || strings.ContainsAny(deployment, "/?#") {
		return nil, fmt.Errorf("azure-openai: deployment %q: %w", deployment, ErrUnshappable)
	}
	if !strings.Contains(query, "api-version=") {
		q := url.Values{"api-version": []string{a.apiVersion}}
		if query == "" {
			query = "?" + q.Encode()
		} else {
			query += "&" + q.Encode()
		}
	}
	if stream {
		// Azure OpenAI is the chat-completions wire — the same
		// meter==bill injection as the OpenAI adapter.
		body = injectStreamUsage(body)
	}
	req := &Request{
		Method: http.MethodPost,
		URL:    a.deploymentURL(deployment) + querySuffix(query),
		Body:   body,
	}
	req.Headers = http.Header{}
	req.Headers.Set("Content-Type", "application/json")
	return req, nil
}

// ParsePassthrough implements Adapter — the OpenAI wire parse; the router
// re-shapes per candidate (Azure's deployment rides ModelRef).
func (a *AzureOpenAIAdapter) ParsePassthrough(body []byte) (*NeutralRequest, error) {
	return a.OpenAIAdapter.ParsePassthrough(body)
}

// Dial implements Adapter: Azure authenticates with the api-key header.
func (a *AzureOpenAIAdapter) Dial(ctx context.Context, req *Request, key string) (*Response, error) {
	return dialJSON(ctx, a.OpenAIAdapter.client, req, func(h http.Header) { h.Set("api-key", key) })
}

func (a *AzureOpenAIAdapter) deploymentURL(deployment string) string {
	return a.base + "/openai/deployments/" + url.PathEscape(deployment) + "/chat/completions"
}
