package jfrog_bridge

import (
	"context"
	"fmt"

	"github.com/content-services/content-sources-backend/pkg/config"
)

const jfrogPartnerName = "jfrog"

var jfrogPartner = partner{
	name:            jfrogPartnerName,
	displayName:     "JFrog",
	enabled:         func() bool { return config.Get().JFrogBridge.Enabled },
	consumerGroupID: func() string { return config.Get().JFrogBridge.ConsumerGroupID },
	adminFeature:    func() config.Feature { return config.Get().Features.AdminJfrogUpload },
	newHandler: func() (PartnerHandler, error) {
		cfg := loadJFrogConfig()
		ecosystems, err := loadJFrogEcosystems()
		if err != nil {
			return nil, err
		}
		logEcosystems(jfrogPartnerName, ecosystems)
		routes := make([]jfrogRoute, 0, len(ecosystems))
		for _, entry := range ecosystems {
			routes = append(routes, jfrogRoute{
				entry:    entry,
				registry: newRegistryClient(entry.registryConfig),
				jfrog:    newJFrogClient(cfg, entry.CatalogRepo),
			})
		}
		return newJFrogHandler(newJFrogClient(cfg, ""), routes), nil
	},
}

// jfrogRoute is everything the JFrog handler needs for one event type.
type jfrogRoute struct {
	entry    ecosystemEntry
	registry RegistryClient
	jfrog    JFrogClient
}

// jfrogHandler delivers artifacts to the JFrog Catalog Partners Artifactory
// and sets the catalog properties on each binary.
type jfrogHandler struct {
	// catalog is used for health checks; uploads use the route's client.
	catalog JFrogClient
	routes  map[string]jfrogRoute
}

func newJFrogHandler(catalog JFrogClient, routes []jfrogRoute) *jfrogHandler {
	h := &jfrogHandler{catalog: catalog, routes: map[string]jfrogRoute{}}
	for _, r := range routes {
		h.routes[r.entry.EventType] = r
	}
	return h
}

func (h *jfrogHandler) Name() string { return jfrogPartnerName }

func (h *jfrogHandler) Ecosystems() ecosystemSet {
	set := ecosystemSet{}
	for eventType, r := range h.routes {
		set[eventType] = r.entry
	}
	return set
}

// Process runs the full JFrog pipeline for a single remediation.
func (h *jfrogHandler) Process(ctx context.Context, rem Remediation) error {
	route, ok := h.routes[normalizeEventType(rem.EventType)]
	if !ok {
		return fmt.Errorf("event_type %q is not configured for %s", normalizeEventType(rem.EventType), h.Name())
	}
	fs, err := fetchFileSet(ctx, h.Name(), route.registry, route.entry, rem, fetchOptions{})
	if err != nil {
		return err
	}
	switch route.entry.Layout {
	case layoutMaven:
		return h.deliverMaven(ctx, route, rem, fs)
	case layoutPyPI:
		return h.deliverPyPI(ctx, route, rem, fs)
	default:
		return fmt.Errorf("unknown layout %q for %s", route.entry.Layout, route.entry.EventType)
	}
}

func (h *jfrogHandler) Status() map[string]interface{} {
	cfg := config.Get().JFrogBridge
	return map[string]interface{}{
		"enabled":     cfg.Enabled,
		"catalog_url": cfg.CatalogURL,
		"ecosystems":  h.Ecosystems().status(),
	}
}

type jfrogHealthResponse struct {
	Healthy  bool          `json:"healthy"`
	JFrog    serviceHealth `json:"jfrog"`
	Registry serviceHealth `json:"registry"`
}

// Health probes JFrog Artifactory and the Lightwell registry of each entry.
func (h *jfrogHandler) Health(ctx context.Context) (bool, interface{}) {
	jfrogErr := h.catalog.Ping(ctx)
	registryErr := pingRegistries(ctx, h.registries())

	healthy := jfrogErr == nil && registryErr == nil
	return healthy, jfrogHealthResponse{
		Healthy:  healthy,
		JFrog:    newServiceHealth(jfrogErr),
		Registry: newServiceHealth(registryErr),
	}
}

func (h *jfrogHandler) registries() map[string]RegistryClient {
	out := make(map[string]RegistryClient, len(h.routes))
	for eventType, r := range h.routes {
		out[eventType] = r.registry
	}
	return out
}
