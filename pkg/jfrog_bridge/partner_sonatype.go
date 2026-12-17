package jfrog_bridge

import (
	"context"
	"fmt"
	"time"

	"github.com/content-services/content-sources-backend/pkg/config"
)

const (
	sonatypePartnerName = "sonatype"
	vexDir              = "vex"
)

var sonatypePartner = partner{
	name:            sonatypePartnerName,
	displayName:     "Sonatype",
	enabled:         func() bool { return config.Get().SonatypeBridge.Enabled },
	consumerGroupID: func() string { return config.Get().SonatypeBridge.ConsumerGroupID },
	adminFeature:    func() config.Feature { return config.Get().Features.AdminSonatypeUpload },
	newHandler: func() (PartnerHandler, error) {
		cfg := loadSonatypeConfig()
		uploader, err := newS3Uploader(cfg)
		if err != nil {
			return nil, err
		}
		ecosystems, err := loadSonatypeEcosystems()
		if err != nil {
			return nil, err
		}
		logEcosystems(sonatypePartnerName, ecosystems)
		routes := make([]sonatypeRoute, 0, len(ecosystems))
		for _, entry := range ecosystems {
			routes = append(routes, sonatypeRoute{entry: entry, registry: newRegistryClient(entry.registryConfig)})
		}
		return newSonatypeHandler(uploader, routes), nil
	},
}

// sonatypeRoute is everything the Sonatype handler needs for one event type.
type sonatypeRoute struct {
	entry    ecosystemEntry
	registry RegistryClient
}

// sonatypeHandler delivers a flat zip bundle, the SBOM, its signature, and
// the VEX document to the partner-owned S3 bucket.
type sonatypeHandler struct {
	s3     S3Uploader
	routes map[string]sonatypeRoute
}

func newSonatypeHandler(s3 S3Uploader, routes []sonatypeRoute) *sonatypeHandler {
	h := &sonatypeHandler{s3: s3, routes: map[string]sonatypeRoute{}}
	for _, r := range routes {
		h.routes[r.entry.EventType] = r
	}
	return h
}

func (h *sonatypeHandler) Name() string { return sonatypePartnerName }

func (h *sonatypeHandler) Ecosystems() ecosystemSet {
	set := ecosystemSet{}
	for eventType, r := range h.routes {
		set[eventType] = r.entry
	}
	return set
}

// Process runs the full Sonatype pipeline for a single remediation.
func (h *sonatypeHandler) Process(ctx context.Context, rem Remediation) error {
	partner := h.Name()
	route, ok := h.routes[normalizeEventType(rem.EventType)]
	if !ok {
		return fmt.Errorf("event_type %q is not configured for %s", normalizeEventType(rem.EventType), partner)
	}

	// 1-4. Fetch and verify the package files, OSV, SBOM, and VEX.
	fs, err := fetchFileSet(ctx, partner, route.registry, route.entry, rem, fetchOptions{classifiers: true})
	if err != nil {
		return err
	}
	vexName, err := sonatypeVEXName(fs.VEXCVEID, fs.VEXTimestamp)
	if err != nil {
		return fmt.Errorf("fetch VEX %s: %w", fs.VEX.Filename, err)
	}
	sbomData := fs.SBOM.Data
	sbomASC := fs.SBOM.Signature

	// 5. Derive the bucket layout from the SBOM and check it describes this artifact.
	coords, err := parseBOMCoordinates(sbomData, rem, fs.PurlType)
	if err != nil {
		return fmt.Errorf("SBOM coordinates: %w", err)
	}
	if err := validateCoordinates(coords, rem, fs.PurlType); err != nil {
		return fmt.Errorf("SBOM coordinates: %w", err)
	}

	// 6. Build the flat zip bundle from every binary, source, and extra file.
	var bundleFiles []bundleFile
	for _, f := range fs.FilesWithRole(roleBinary, roleSource, roleExtra) {
		bundleFiles = append(bundleFiles, bundleFile{Name: f.Filename, Data: f.Data})
	}
	zipData, err := buildBundleZip(bundleFiles)
	if err != nil {
		return fmt.Errorf("build bundle: %w", err)
	}

	// 7. Upload to the partner S3 bucket. The VEX document goes under the
	// bucket-root vex/ directory. The SBOM goes last so its presence marks
	// a complete delivery.
	keyBase := fmt.Sprintf("%s/%s-%s", bundleBasePath(coords), coords.Name, coords.Version)
	zipPath := keyBase + ".zip"
	sbomPath := keyBase + ".bom.json"

	logPartnerPipeline(partner, rem, "uploading bundle to partner S3")
	if err := h.s3.UploadFile(ctx, zipPath, zipData, "application/zip"); err != nil {
		return fmt.Errorf("upload bundle: %w", err)
	}
	logPartnerPipeline(partner, rem, "uploading SBOM signature to partner S3")
	if err := h.s3.UploadFile(ctx, sbomPath+".asc", sbomASC, "application/pgp-signature"); err != nil {
		return fmt.Errorf("upload SBOM signature: %w", err)
	}
	logPartnerPipeline(partner, rem, "uploading VEX to partner S3", pipelineLogStr("vex_name", vexName))
	if err := h.s3.UploadRootFile(ctx, vexDir+"/"+vexName, fs.VEX.Data, "application/json"); err != nil {
		return fmt.Errorf("upload VEX %s: %w", vexName, err)
	}
	logPartnerPipeline(partner, rem, "uploading SBOM to partner S3")
	if err := h.s3.UploadFile(ctx, sbomPath, sbomData, "application/json"); err != nil {
		return fmt.Errorf("upload SBOM: %w", err)
	}

	// 8. Verify
	logPartnerPipeline(partner, rem, "verifying delivery")
	if err := h.s3.VerifyDelivery(ctx, zipPath); err != nil {
		return fmt.Errorf("verify delivery: %w", err)
	}

	return nil
}

func (h *sonatypeHandler) Status() map[string]interface{} {
	cfg := config.Get().SonatypeBridge
	// Never include S3 credentials in this response.
	return map[string]interface{}{
		"enabled":    cfg.Enabled,
		"s3_url":     cfg.S3.URL,
		"s3_bucket":  cfg.S3.Name,
		"s3_region":  cfg.S3.Region,
		"ecosystems": h.Ecosystems().status(),
	}
}

type sonatypeHealthResponse struct {
	Healthy  bool          `json:"healthy"`
	S3       serviceHealth `json:"s3"`
	Registry serviceHealth `json:"registry"`
}

// Health probes the partner S3 bucket and the Lightwell registry of each entry.
func (h *sonatypeHandler) Health(ctx context.Context) (bool, interface{}) {
	s3Err := h.s3.Ping(ctx)
	registries := make(map[string]RegistryClient, len(h.routes))
	for eventType, r := range h.routes {
		registries[eventType] = r.registry
	}
	registryErr := pingRegistries(ctx, registries)

	healthy := s3Err == nil && registryErr == nil
	return healthy, sonatypeHealthResponse{
		Healthy:  healthy,
		S3:       newServiceHealth(s3Err),
		Registry: newServiceHealth(registryErr),
	}
}

// sonatypeVEXName returns the delivered VEX filename: "{cveID}-{utc}.bom.json"
// for a single-CVE document, "{utc}.bom.json" for a multi-CVE one.
func sonatypeVEXName(cveID, timestamp string) (string, error) {
	if cveID == "" {
		return bundledVEXObjectName(timestamp)
	}
	return vexObjectName(cveID, timestamp)
}

// vexObjectName builds the delivered single-CVE VEX filename
// "{cveID}-{full-UTC-timestamp}.bom.json" from the ISO-8601 build timestamp,
// normalized to UTC.
func vexObjectName(cveID, timestamp string) (string, error) {
	utcTimestamp, err := vexTimestamp(timestamp)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s-%s.bom.json", cveID, utcTimestamp), nil
}

// bundledVEXObjectName builds the delivered multi-CVE VEX filename
// "{full-UTC-timestamp}.bom.json" from the ISO-8601 build timestamp, normalized to UTC.
func bundledVEXObjectName(timestamp string) (string, error) {
	utcTimestamp, err := vexTimestamp(timestamp)
	if err != nil {
		return "", err
	}
	return utcTimestamp + ".bom.json", nil
}

func vexTimestamp(timestamp string) (string, error) {
	t, err := time.Parse(time.RFC3339, timestamp)
	if err != nil {
		return "", fmt.Errorf("parse VEX timestamp %q: %w", timestamp, err)
	}
	return t.UTC().Format(time.RFC3339Nano), nil
}
