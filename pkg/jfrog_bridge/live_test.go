//go:build integration

package jfrog_bridge

import (
	"context"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestLocalPublish_SpringCore runs the full pipeline against the JFrog
// Catalog Artifactory configured in jfrog_bridge (catalog_url, catalog_repo,
// catalog_token), using local testdata for the registry (JAR, POM, OSV) plus a
// test SBOM, signature, and VEX document.
//
// Prerequisites:
//   - jfrog_bridge.catalog_token set in config.yaml (or the
//     JFROG_BRIDGE_CATALOG_TOKEN env var, which overrides it)
//   - testdata fixtures in place (JAR, POM, OSV)
//
// Run:
//
//	go test -tags integration ./pkg/jfrog_bridge/ -run TestLocalPublish_SpringCore -v
func TestLocalPublish_SpringCore(t *testing.T) {
	cfg, entry := jfrogLiveConfig(t)

	jarPath := testdataPath("registry", "org", "springframework",
		"spring-core", "5.3.18.rhlw-00003", "spring-core-5.3.18.rhlw-00003.jar")
	if _, err := os.Stat(jarPath); os.IsNotExist(err) {
		t.Skip("JAR fixture not found; skipping")
	}
	jarData, err := os.ReadFile(jarPath)
	require.NoError(t, err)

	pomData, err := os.ReadFile(testdataPath("registry", "org", "springframework",
		"spring-core", "5.3.18.rhlw-00003", "spring-core-5.3.18.rhlw-00003.pom"))
	require.NoError(t, err)

	registryServer := httptest.NewServer(pipelineRegistryHandler(jarData, pomData, testSBOMBody, testASCBody))
	defer registryServer.Close()

	osvServer := httptest.NewServer(pipelineOSVHandler())
	defer osvServer.Close()

	registry := &httpRegistryClient{
		httpClient:  registryServer.Client(),
		registryURL: registryServer.URL,
		osvURL:      osvServer.URL,
		vexURL:      osvServer.URL,
		maxRetries:  0,
	}

	jfrog := newJFrogClient(cfg, entry.CatalogRepo)
	handler := newTestJFrogHandler(registry, jfrog, entry.RegistryURL)

	rem := Remediation{
		Namespace:   "org.springframework",
		Name:        "spring-core",
		Version:     "5.3.18.rhlw-00003",
		BaseVersion: "5.3.18",
		CVEsFixed:   []string{"CVE-2025-41249"},
	}

	t.Log("pipeline: fetch(local testdata) -> SBOM+VEX -> upload(JFrog) -> verify")
	err = handler.Process(context.Background(), rem)
	require.NoError(t, err)

	t.Log("pipeline completed")
	t.Log("verify at: " + jfrogCatalogUIURL(cfg, entry, "org/springframework/spring-core/5.3.18.rhlw-00003"))
}

// TestLivePublish_SpringCore runs the full end-to-end pipeline: fetches
// JAR, POM, SBOM, SBOM signature, OSV records, and VEX from the real
// Lightwell registry on packages.redhat.com, then uploads to the JFrog
// Catalog Artifactory configured in jfrog_bridge.
//
// Prerequisites:
//   - jfrog_bridge.catalog_token set in config.yaml (or the
//     JFROG_BRIDGE_CATALOG_TOKEN env var, which overrides it)
//   - clients.lightwell.username and password set in config.yaml
//   - the remediated Maven repository contains the SBOM and its .asc
//   - the OSV file repository contains the matching multi-CVE VEX
//
// Run:
//
//	go test -tags integration ./pkg/jfrog_bridge/ -run TestLivePublish_SpringCore -v
func TestLivePublish_SpringCore(t *testing.T) {
	cfg, entry := jfrogLiveConfig(t)
	if entry.RegistryUsername == "" || entry.RegistryPassword == "" {
		t.Skip("clients.lightwell credentials not set; skipping")
	}

	registry := newRegistryClient(entry.registryConfig)
	jfrog := newJFrogClient(cfg, entry.CatalogRepo)
	handler := newTestJFrogHandler(registry, jfrog, entry.RegistryURL)

	rem := Remediation{
		Namespace:   "org.springframework",
		Name:        "spring-core",
		Version:     "5.3.18.rhlw-00003",
		BaseVersion: "5.3.18",
		CVEsFixed:   []string{"CVE-2025-41249"},
	}

	t.Log("pipeline: fetch(packages.redhat.com) -> SBOM+VEX -> upload(JFrog) -> verify")
	err := handler.Process(context.Background(), rem)
	require.NoError(t, err)

	t.Log("pipeline completed")
	t.Log("verify at: " + jfrogCatalogUIURL(cfg, entry, "org/springframework/spring-core/5.3.18.rhlw-00003"))
}

// jfrogLiveConfig loads the JFrog bridge config (config.yaml plus env
// overrides) and its java-remediated entry, and skips the test when the
// catalog settings are incomplete.
func jfrogLiveConfig(t *testing.T) (jfrogConfig, ecosystemEntry) {
	t.Helper()
	cfg := loadJFrogConfig()
	if cfg.CatalogToken == "" {
		t.Skip("jfrog_bridge.catalog_token not set; skipping")
	}
	ecosystems, err := loadJFrogEcosystems()
	require.NoError(t, err)
	entry, err := ecosystems.lookup(defaultEventType, false)
	if err != nil {
		t.Skipf("%v; skipping", err)
	}
	if cfg.CatalogURL == "" || entry.CatalogRepo == "" {
		t.Skip("jfrog_bridge.catalog_url or the java-remediated catalog_repo not set; skipping")
	}
	return cfg, entry
}

// jfrogCatalogUIURL returns the Artifactory UI link for a path in the
// entry's catalog repo.
func jfrogCatalogUIURL(cfg jfrogConfig, entry ecosystemEntry, repoPath string) string {
	return strings.TrimSuffix(cfg.CatalogURL, "/") + "/ui/repos/tree/General/" + entry.CatalogRepo + "/" + repoPath
}
