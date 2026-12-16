package jfrog_bridge

import (
	"context"
	"encoding/xml"
	"fmt"
	"time"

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
	default:
		return fmt.Errorf("unknown layout %q for %s", route.entry.Layout, route.entry.EventType)
	}
}

// deliverMaven uploads a Maven file set to a JFrog Maven repository: the JAR,
// POM, SBOM and its signature, VEX, and generated maven-metadata.xml. It sets
// the catalog properties on the JAR.
func (h *jfrogHandler) deliverMaven(ctx context.Context, route jfrogRoute, rem Remediation, fs *FileSet) error {
	partner := h.Name()
	binaries := fs.FilesWithRole(roleBinary)
	if len(binaries) != 1 {
		return fmt.Errorf("maven layout needs one binary, got %d", len(binaries))
	}
	jar := binaries[0]
	pom, ok := fs.File(mavenPOMFilename(rem))
	if !ok {
		return fmt.Errorf("maven layout: %s missing from file set", mavenPOMFilename(rem))
	}

	// 5. Upload bundle to JFrog
	gp := groupPath(rem.Namespace)
	deployBase := fmt.Sprintf("%s/%s/%s", gp, rem.Name, rem.Version)

	jarPath := fmt.Sprintf("%s/%s", deployBase, jar.Filename)
	logPartnerPipeline(partner, rem, "uploading JAR to partner")
	if err := route.jfrog.UploadFile(ctx, jarPath, jar.Data, "application/java-archive"); err != nil {
		return fmt.Errorf("upload JAR: %w", err)
	}

	pomPath := fmt.Sprintf("%s/%s", deployBase, pom.Filename)
	logPartnerPipeline(partner, rem, "uploading POM to partner")
	if err := route.jfrog.UploadFile(ctx, pomPath, pom.Data, "application/xml"); err != nil {
		return fmt.Errorf("upload POM: %w", err)
	}

	sbomPath := fmt.Sprintf("%s/sbom/%s-%s.bom.json", deployBase, rem.Name, rem.Version)
	logPartnerPipeline(partner, rem, "uploading SBOM to partner")
	if err := route.jfrog.UploadFile(ctx, sbomPath, fs.SBOM.Data, "application/json"); err != nil {
		return fmt.Errorf("upload SBOM: %w", err)
	}
	logPartnerPipeline(partner, rem, "uploading SBOM signature to partner")
	if err := route.jfrog.UploadFile(ctx, sbomPath+".asc", fs.SBOM.Signature, "application/pgp-signature"); err != nil {
		return fmt.Errorf("upload SBOM signature: %w", err)
	}

	vexPath := fmt.Sprintf("%s/vex/%s-%s.bom.json", deployBase, rem.Name, rem.Version)
	logPartnerPipeline(partner, rem, "uploading VEX to partner")
	if err := route.jfrog.UploadFile(ctx, vexPath, fs.VEX.Data, "application/json"); err != nil {
		return fmt.Errorf("upload VEX: %w", err)
	}

	// 6. Upload maven-metadata.xml
	metadataXML := generateMavenMetadata(rem.Namespace, rem.Name, rem.Version)
	metadataPath := fmt.Sprintf("%s/%s/maven-metadata.xml", gp, rem.Name)
	logPartnerPipeline(partner, rem, "uploading maven-metadata to partner")
	if err := route.jfrog.UploadFile(ctx, metadataPath, metadataXML, "application/xml"); err != nil {
		return fmt.Errorf("upload maven-metadata.xml: %w", err)
	}

	// 7. Set catalog properties on JAR
	props := map[string]string{
		"catalog.name":                   fmt.Sprintf("%s:%s", rem.Namespace, rem.Name),
		"catalog.version":                rem.Version,
		"catalog.compatible_with":        rem.BaseVersion, // comma-separated if multiple base versions match in the future
		"catalog.vendor_remote_repo_url": fs.RegistryURL,
		"license":                        "Apache-2.0",
	}
	logPartnerPipeline(partner, rem, "setting catalog properties on JAR")
	if err := route.jfrog.SetProperties(ctx, jarPath, props); err != nil {
		return fmt.Errorf("set properties: %w", err)
	}

	// 8. Verify
	logPartnerPipeline(partner, rem, "verifying delivery")
	if err := route.jfrog.VerifyDelivery(ctx, jarPath); err != nil {
		return fmt.Errorf("verify delivery: %w", err)
	}

	return nil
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

type mavenMetadata struct {
	XMLName    xml.Name        `xml:"metadata"`
	GroupID    string          `xml:"groupId"`
	ArtifactID string          `xml:"artifactId"`
	Versioning mavenVersioning `xml:"versioning"`
}

type mavenVersioning struct {
	Latest      string           `xml:"latest"`
	Release     string           `xml:"release"`
	Versions    mavenVersionList `xml:"versions"`
	LastUpdated string           `xml:"lastUpdated"`
}

type mavenVersionList struct {
	Version []string `xml:"version"`
}

func generateMavenMetadata(groupID, artifactID, version string) []byte {
	ts := time.Now().UTC().Format("20060102150405")
	meta := mavenMetadata{
		GroupID:    groupID,
		ArtifactID: artifactID,
		Versioning: mavenVersioning{
			Latest:  version,
			Release: version,
			Versions: mavenVersionList{
				Version: []string{version},
			},
			LastUpdated: ts,
		},
	}
	data, err := xml.MarshalIndent(meta, "", "  ")
	if err != nil {
		return []byte{}
	}
	return append([]byte(xml.Header), data...)
}
