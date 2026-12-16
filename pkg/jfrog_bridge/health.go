package jfrog_bridge

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"

	"github.com/labstack/echo/v4"
)

// pingRegistries pings the registry of each event type and joins the
// failures. No registry is not a failure.
func pingRegistries(ctx context.Context, registries map[string]RegistryClient) error {
	eventTypes := make([]string, 0, len(registries))
	for eventType := range registries {
		eventTypes = append(eventTypes, eventType)
	}
	sort.Strings(eventTypes)
	var errs []error
	for _, eventType := range eventTypes {
		if err := registries[eventType].Ping(ctx); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", eventType, err))
		}
	}
	return errors.Join(errs...)
}

type serviceHealth struct {
	Reachable bool   `json:"reachable"`
	Error     string `json:"error,omitempty"`
}

func newServiceHealth(err error) serviceHealth {
	if err != nil {
		return serviceHealth{Reachable: false, Error: err.Error()}
	}
	return serviceHealth{Reachable: true}
}

// health is a readiness check: it probes the partner's external dependencies
// and returns 503 when any is unreachable. A failure means the bridge cannot
// do useful work, but restarting the process would not help — do not use
// this as a liveness probe.
func (h *adminHandler) health(c echo.Context) error {
	healthy, body := bridgeFromContext(c).partner.Health(c.Request().Context())

	status := http.StatusOK
	if !healthy {
		status = http.StatusServiceUnavailable
	}
	return c.JSON(status, body)
}
