package jfrog_bridge

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/content-services/content-sources-backend/pkg/config"
)

const (
	discoveryMaven        = "maven"
	discoveryPackageIndex = "package_index"

	nameFormGroupArtifact = "group_artifact"
	nameFormBare          = "bare"
	nameFormNPM           = "npm"

	layoutMaven = "maven"

	purlTypeMaven = "maven"

	// defaultEventType is used when a message has no eventtype.
	defaultEventType = "java-remediated"
)

// indexPathPlaceholders are the placeholders allowed in index_path_template.
var indexPathPlaceholders = map[string]bool{
	"registry_url":   true,
	"namespace":      true,
	"name":           true,
	"group_path":     true,
	"version":        true,
	"index_filename": true,
}

var placeholderPattern = regexp.MustCompile(`\{([^{}]*)\}`)

// registryConfig holds the Lightwell registry settings for one ecosystem entry.
type registryConfig struct {
	RegistryURL    string
	RegistryOSVURL string
	RegistryVEXURL string
	MaxRetries     int
	RequestTimeout int
	// Registry auth reuses clients.lightwell
	RegistryUsername string
	RegistryPassword string
}

// ecosystemEntry is one resolved {ecosystem}-{access} entry of a partner. It
// joins the partner's ecosystem settings with the shared registry URLs.
type ecosystemEntry struct {
	EventType         string
	Enabled           bool
	Discovery         string
	PurlType          string
	NameForm          string
	SignatureSuffix   string
	IndexPathTemplate string
	// JFrog only.
	Layout      string
	CatalogRepo string
	registryConfig
}

// ecosystemSet holds a partner's valid entries keyed by event type. Disabled
// entries are kept so the admin simulate endpoint can exercise them.
type ecosystemSet map[string]ecosystemEntry

// lookup returns the entry for eventType. An empty eventType selects
// java-remediated. Unless includeDisabled is set, a disabled entry is an
// error, the same as a missing one.
func (s ecosystemSet) lookup(eventType string, includeDisabled bool) (ecosystemEntry, error) {
	key := normalizeEventType(eventType)
	entry, ok := s[key]
	if !ok {
		return ecosystemEntry{}, fmt.Errorf("event_type %q is not configured", key)
	}
	if !entry.Enabled && !includeDisabled {
		return ecosystemEntry{}, fmt.Errorf("event_type %q is disabled", key)
	}
	return entry, nil
}

// eventTypes returns the configured event types in sorted order.
func (s ecosystemSet) eventTypes() []string {
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// status returns the non-secret settings of each entry for the admin API.
func (s ecosystemSet) status() map[string]interface{} {
	out := make(map[string]interface{}, len(s))
	for eventType, e := range s {
		st := map[string]interface{}{
			"enabled":          e.Enabled,
			"discovery":        e.Discovery,
			"purl_type":        e.PurlType,
			"name_form":        e.NameForm,
			"registry_url":     e.RegistryURL,
			"registry_osv_url": e.RegistryOSVURL,
			"registry_vex_url": e.RegistryVEXURL,
		}
		if e.Layout != "" {
			st["layout"] = e.Layout
		}
		if e.CatalogRepo != "" {
			st["catalog_repo"] = e.CatalogRepo
		}
		out[eventType] = st
	}
	return out
}

func normalizeEventType(eventType string) string {
	if eventType == "" {
		return defaultEventType
	}
	return eventType
}

// entryCheck returns partner-specific startup problems for an entry.
type entryCheck func(ecosystemEntry) []string

// resolveEcosystems builds a partner's entries from its ecosystems map and the
// shared ecosystem registry map. An enabled entry that fails a startup check
// is an error. A disabled entry that fails one is dropped.
func resolveEcosystems(partner string, ecosystems map[string]config.BridgeEcosystem, shared map[string]map[string]config.EcosystemRegistry,
	maxRetries, requestTimeout int, lightwell config.Lightwell, check entryCheck) (ecosystemSet, error) {
	set := ecosystemSet{}
	var failures []string
	for ecoName, eco := range ecosystems {
		for accessName, access := range eco.Access {
			eventType := ecoName + "-" + accessName
			registry, hasRegistry := shared[ecoName][accessName]
			entry := ecosystemEntry{
				EventType:         eventType,
				Enabled:           access.Enabled,
				Discovery:         eco.Discovery,
				PurlType:          eco.PurlType,
				NameForm:          eco.NameForm,
				SignatureSuffix:   eco.SignatureSuffix,
				IndexPathTemplate: eco.IndexPathTemplate,
				Layout:            eco.Layout,
				CatalogRepo:       access.CatalogRepo,
				registryConfig: registryConfig{
					RegistryURL:      registry.RegistryURL,
					RegistryOSVURL:   registry.RegistryOSVURL,
					RegistryVEXURL:   registry.RegistryVEXURL,
					MaxRetries:       maxRetries,
					RequestTimeout:   requestTimeout,
					RegistryUsername: lightwell.Username,
					RegistryPassword: lightwell.Password,
				},
			}
			problems := validateEntry(entry, hasRegistry)
			if check != nil {
				problems = append(problems, check(entry)...)
			}
			if len(problems) > 0 {
				msg := fmt.Sprintf("%s: %s", eventType, strings.Join(problems, "; "))
				if entry.Enabled {
					failures = append(failures, msg)
				} else {
					bridgeLog().Info().Str("partner", partner).Str("event_type", eventType).
						Msgf("content-bridge: disabled ecosystem entry is incomplete and is not available: %s", strings.Join(problems, "; "))
				}
				continue
			}
			set[eventType] = entry
		}
	}
	if len(failures) > 0 {
		sort.Strings(failures)
		return nil, fmt.Errorf("invalid %s ecosystem config: %s", partner, strings.Join(failures, " | "))
	}
	return set, nil
}

// validateEntry applies the startup checks shared by every partner.
func validateEntry(e ecosystemEntry, hasRegistry bool) []string {
	var problems []string
	ecoName, accessName, _ := strings.Cut(e.EventType, "-")
	if !hasRegistry {
		problems = append(problems, fmt.Sprintf("no ecosystem.%s.%s registry entry", ecoName, accessName))
	}
	if e.RegistryURL == "" {
		problems = append(problems, "empty registry_url")
	}
	if e.RegistryOSVURL == "" {
		problems = append(problems, "empty registry_osv_url")
	}
	if e.RegistryVEXURL == "" {
		problems = append(problems, "empty registry_vex_url")
	}
	if e.PurlType == "" {
		problems = append(problems, "empty purl_type")
	}
	switch e.NameForm {
	case nameFormGroupArtifact, nameFormBare, nameFormNPM:
	case "":
		problems = append(problems, "empty name_form")
	default:
		problems = append(problems, fmt.Sprintf("unknown name_form %q", e.NameForm))
	}
	switch e.Discovery {
	case discoveryMaven:
		if e.NameForm != nameFormGroupArtifact {
			problems = append(problems, "discovery maven requires name_form group_artifact")
		}
	case discoveryPackageIndex:
		if e.SignatureSuffix == "" {
			problems = append(problems, "discovery package_index requires signature_suffix")
		}
	default:
		problems = append(problems, fmt.Sprintf("unknown discovery %q", e.Discovery))
	}
	for _, m := range placeholderPattern.FindAllStringSubmatch(e.IndexPathTemplate, -1) {
		if !indexPathPlaceholders[m[1]] {
			problems = append(problems, fmt.Sprintf("unknown index_path_template placeholder {%s}", m[1]))
		}
	}
	return problems
}

// logEcosystems logs each resolved entry so a wrong environment value is
// visible at startup.
func logEcosystems(partner string, set ecosystemSet) {
	if len(set) == 0 {
		bridgeLog().Warn().Str("partner", partner).Msg("content-bridge: no ecosystem entry is configured")
		return
	}
	for _, eventType := range set.eventTypes() {
		e := set[eventType]
		ev := bridgeLog().Info().Str("partner", partner).Str("event_type", eventType).
			Bool("enabled", e.Enabled).Str("discovery", e.Discovery).
			Str("registry_url", e.RegistryURL).Str("registry_osv_url", e.RegistryOSVURL).
			Str("registry_vex_url", e.RegistryVEXURL)
		if e.Layout != "" {
			ev = ev.Str("layout", e.Layout).Str("catalog_repo", e.CatalogRepo)
		}
		ev.Msg("content-bridge: ecosystem entry")
	}
}

type jfrogConfig struct {
	Enabled         bool
	CatalogURL      string
	CatalogToken    string
	ConsumerGroupID string
	MaxRetries      int
	RequestTimeout  int
}

type sonatypeConfig struct {
	Enabled         bool
	ConsumerGroupID string
	MaxRetries      int
	RequestTimeout  int
	// Partner S3 bucket, unrelated to any other object store in the service.
	S3URL          string
	S3Bucket       string
	S3Region       string
	S3AccessKey    string
	S3SecretKey    string
	S3UsePathStyle bool
}

func loadJFrogConfig() jfrogConfig {
	cfg := config.Get()

	return jfrogConfig{
		Enabled:         cfg.JFrogBridge.Enabled,
		CatalogURL:      cfg.JFrogBridge.CatalogURL,
		CatalogToken:    cfg.JFrogBridge.CatalogToken,
		ConsumerGroupID: cfg.JFrogBridge.ConsumerGroupID,
		MaxRetries:      cfg.JFrogBridge.MaxRetries,
		RequestTimeout:  cfg.JFrogBridge.RequestTimeout,
	}
}

// loadJFrogEcosystems resolves and checks the JFrog bridge ecosystem entries.
func loadJFrogEcosystems() (ecosystemSet, error) {
	cfg := config.Get()
	return resolveEcosystems(jfrogPartnerName, cfg.JFrogBridge.Ecosystems, cfg.Ecosystem,
		cfg.JFrogBridge.MaxRetries, cfg.JFrogBridge.RequestTimeout, cfg.Clients.Lightwell, checkJFrogEntry)
}

// checkJFrogEntry applies the JFrog-only startup checks.
func checkJFrogEntry(e ecosystemEntry) []string {
	var problems []string
	switch e.Layout {
	case layoutMaven:
		if e.PurlType != purlTypeMaven {
			problems = append(problems, "layout maven requires purl_type maven")
		}
		if e.Discovery != discoveryMaven {
			problems = append(problems, "layout maven requires discovery maven")
		}
	case layoutPyPI:
		if !strings.EqualFold(e.PurlType, "pypi") {
			problems = append(problems, "layout pypi requires purl_type pypi")
		}
		if e.Discovery != discoveryPackageIndex {
			problems = append(problems, "layout pypi requires discovery package_index")
		}
	case "":
		problems = append(problems, "empty layout")
	default:
		problems = append(problems, fmt.Sprintf("unknown layout %q", e.Layout))
	}
	if e.CatalogRepo == "" {
		problems = append(problems, "empty catalog_repo")
	}
	return problems
}

func loadSonatypeConfig() sonatypeConfig {
	cfg := config.Get()

	return sonatypeConfig{
		Enabled:         cfg.SonatypeBridge.Enabled,
		ConsumerGroupID: cfg.SonatypeBridge.ConsumerGroupID,
		MaxRetries:      cfg.SonatypeBridge.MaxRetries,
		RequestTimeout:  cfg.SonatypeBridge.RequestTimeout,
		S3URL:           cfg.SonatypeBridge.S3.URL,
		S3Bucket:        cfg.SonatypeBridge.S3.Name,
		S3Region:        cfg.SonatypeBridge.S3.Region,
		S3AccessKey:     cfg.SonatypeBridge.S3.AccessKey,
		S3SecretKey:     cfg.SonatypeBridge.S3.SecretKey,
		S3UsePathStyle:  cfg.SonatypeBridge.UsePathStyle,
	}
}

// loadSonatypeEcosystems resolves and checks the Sonatype bridge ecosystem entries.
func loadSonatypeEcosystems() (ecosystemSet, error) {
	cfg := config.Get()
	return resolveEcosystems(sonatypePartnerName, cfg.SonatypeBridge.Ecosystems, cfg.Ecosystem,
		cfg.SonatypeBridge.MaxRetries, cfg.SonatypeBridge.RequestTimeout, cfg.Clients.Lightwell, nil)
}

// validateS3 ensures all partner S3 settings are explicitly configured, so the
// bridge never falls back to ambient AWS credentials or a different bucket.
func (c sonatypeConfig) validateS3() error {
	var missing []string
	if c.S3Bucket == "" {
		missing = append(missing, "sonatype_bridge.s3.name")
	}
	if c.S3Region == "" {
		missing = append(missing, "sonatype_bridge.s3.region")
	}
	if c.S3AccessKey == "" {
		missing = append(missing, "sonatype_bridge.s3.access_key")
	}
	if c.S3SecretKey == "" {
		missing = append(missing, "sonatype_bridge.s3.secret_key")
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required partner S3 settings: %s", strings.Join(missing, ", "))
	}
	return nil
}
