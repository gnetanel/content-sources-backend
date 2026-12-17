package jfrog_bridge

import (
	"testing"

	"github.com/content-services/content-sources-backend/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// defaultSharedRegistry mirrors the code defaults of the top-level ecosystem map.
func defaultSharedRegistry() map[string]map[string]config.EcosystemRegistry {
	return map[string]map[string]config.EcosystemRegistry{
		"java": {"remediated": {
			RegistryURL:    "https://packages.redhat.com/lightwell/java/remediated",
			RegistryOSVURL: "https://packages.redhat.com/lightwell/osv/java/remediated",
			RegistryVEXURL: "https://packages.redhat.com/lightwell/vex/java/remediated",
		}},
		"python": {"remediated": {
			RegistryURL:    "https://packages.redhat.com/lightwell/python/remediated",
			RegistryOSVURL: "https://packages.redhat.com/lightwell/osv/python/remediated",
			RegistryVEXURL: "https://packages.redhat.com/lightwell/vex/python/remediated",
		}},
	}
}

// defaultJFrogEcosystems mirrors the jfrog_bridge.ecosystems code defaults.
func defaultJFrogEcosystems() map[string]config.BridgeEcosystem {
	return map[string]config.BridgeEcosystem{
		"java": {
			Discovery: "maven", PurlType: "maven", NameForm: "group_artifact", SignatureSuffix: ".asc", Layout: "maven",
			Access: map[string]config.BridgeAccess{"remediated": {Enabled: true, CatalogRepo: "redhat-partner-maven-lightwell"}},
		},
		"python": {
			Discovery: "package_index", PurlType: "pypi", NameForm: "bare", SignatureSuffix: ".asc", Layout: "pypi",
			Access: map[string]config.BridgeAccess{"remediated": {Enabled: false, CatalogRepo: "redhat-partner-pypi-lightwell"}},
		},
	}
}

// defaultSonatypeEcosystems mirrors the sonatype_bridge.ecosystems code defaults.
func defaultSonatypeEcosystems() map[string]config.BridgeEcosystem {
	ecos := defaultJFrogEcosystems()
	for name, eco := range ecos {
		eco.Layout = ""
		access := eco.Access["remediated"]
		access.CatalogRepo = ""
		eco.Access = map[string]config.BridgeAccess{"remediated": access}
		ecos[name] = eco
	}
	return ecos
}

func resolveJFrog(ecos map[string]config.BridgeEcosystem, shared map[string]map[string]config.EcosystemRegistry) (ecosystemSet, error) {
	return resolveEcosystems(jfrogPartnerName, ecos, shared, 3, 60, config.Lightwell{Username: "u", Password: "p"}, checkJFrogEntry)
}

func resolveSonatype(ecos map[string]config.BridgeEcosystem, shared map[string]map[string]config.EcosystemRegistry) (ecosystemSet, error) {
	return resolveEcosystems(sonatypePartnerName, ecos, shared, 3, 60, config.Lightwell{}, nil)
}

func TestLoadConfig_DefaultsJavaEntry(t *testing.T) {
	jfrog, err := resolveJFrog(defaultJFrogEcosystems(), defaultSharedRegistry())
	require.NoError(t, err)
	sonatype, err := resolveSonatype(defaultSonatypeEcosystems(), defaultSharedRegistry())
	require.NoError(t, err)

	java, err := jfrog.lookup("java-remediated", false)
	require.NoError(t, err)
	assert.Equal(t, discoveryMaven, java.Discovery)
	assert.Equal(t, nameFormGroupArtifact, java.NameForm)
	assert.Equal(t, layoutMaven, java.Layout)
	assert.Equal(t, "redhat-partner-maven-lightwell", java.CatalogRepo)
	assert.Equal(t, "https://packages.redhat.com/lightwell/java/remediated", java.RegistryURL)
	assert.Equal(t, "https://packages.redhat.com/lightwell/vex/java/remediated", java.RegistryVEXURL)
	assert.Equal(t, 3, java.MaxRetries)
	assert.Equal(t, 60, java.RequestTimeout)
	assert.Equal(t, "u", java.RegistryUsername)

	_, err = sonatype.lookup("java-remediated", false)
	require.NoError(t, err)

	// python-remediated is disabled for both partners and kept for simulate.
	_, err = jfrog.lookup("python-remediated", false)
	assert.ErrorContains(t, err, "disabled")
	jfrogPy, err := jfrog.lookup("python-remediated", true)
	require.NoError(t, err)
	assert.Equal(t, layoutPyPI, jfrogPy.Layout)
	assert.Equal(t, "redhat-partner-pypi-lightwell", jfrogPy.CatalogRepo)
	_, err = sonatype.lookup("python-remediated", false)
	assert.ErrorContains(t, err, "disabled")
	py, err := sonatype.lookup("python-remediated", true)
	require.NoError(t, err)
	assert.Equal(t, discoveryPackageIndex, py.Discovery)
	assert.Equal(t, "https://packages.redhat.com/lightwell/vex/python/remediated", py.RegistryVEXURL)
}

func TestLoadConfig_EmptyEventTypeSelectsJava(t *testing.T) {
	set, err := resolveSonatype(defaultSonatypeEcosystems(), defaultSharedRegistry())
	require.NoError(t, err)
	entry, err := set.lookup("", false)
	require.NoError(t, err)
	assert.Equal(t, "java-remediated", entry.EventType)
}

func TestLoadConfig_RegistryFromTopLevel(t *testing.T) {
	shared := defaultSharedRegistry()
	shared["java"]["remediated"] = config.EcosystemRegistry{
		RegistryURL: "https://stage/java", RegistryOSVURL: "https://stage/osv", RegistryVEXURL: "https://stage/vex",
	}
	jfrog, err := resolveJFrog(defaultJFrogEcosystems(), shared)
	require.NoError(t, err)
	sonatype, err := resolveSonatype(defaultSonatypeEcosystems(), shared)
	require.NoError(t, err)
	for _, set := range []ecosystemSet{jfrog, sonatype} {
		java := set["java-remediated"]
		assert.Equal(t, "https://stage/java", java.RegistryURL)
		assert.Equal(t, "https://stage/osv", java.RegistryOSVURL)
		assert.Equal(t, "https://stage/vex", java.RegistryVEXURL)
	}
}

func TestLoadConfig_MissingTopLevelEntry(t *testing.T) {
	shared := defaultSharedRegistry()
	delete(shared, "java")
	_, err := resolveSonatype(defaultSonatypeEcosystems(), shared)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no ecosystem.java.remediated registry entry")
}

func TestLoadConfig_EmptyRegistryFails(t *testing.T) {
	shared := defaultSharedRegistry()
	java := shared["java"]["remediated"]
	java.RegistryURL = ""
	shared["java"]["remediated"] = java
	_, err := resolveJFrog(defaultJFrogEcosystems(), shared)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "java-remediated: empty registry_url")
}

func TestLoadConfig_RejectsUnknownLayout(t *testing.T) {
	ecos := defaultJFrogEcosystems()
	java := ecos["java"]
	java.Layout = "conan"
	ecos["java"] = java
	_, err := resolveJFrog(ecos, defaultSharedRegistry())
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unknown layout "conan"`)
}

func TestLoadConfig_JFrogChecks(t *testing.T) {
	tests := map[string]struct {
		mutate func(*config.BridgeEcosystem)
		want   string
	}{
		"empty catalog_repo": {func(e *config.BridgeEcosystem) {
			e.Access = map[string]config.BridgeAccess{"remediated": {Enabled: true}}
		}, "empty catalog_repo"},
		"maven layout needs maven purl": {func(e *config.BridgeEcosystem) { e.PurlType = "pypi" }, "layout maven requires purl_type maven"},
		"pypi layout needs package_index": {func(e *config.BridgeEcosystem) {
			e.Layout, e.PurlType = "pypi", "pypi"
		}, "layout pypi requires discovery package_index"},
		"pypi layout needs pypi purl": {func(e *config.BridgeEcosystem) {
			e.Layout, e.Discovery, e.NameForm = "pypi", "package_index", "bare"
		}, "layout pypi requires purl_type pypi"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ecos := defaultJFrogEcosystems()
			java := ecos["java"]
			tc.mutate(&java)
			ecos["java"] = java
			_, err := resolveJFrog(ecos, defaultSharedRegistry())
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestLoadConfig_SharedChecks(t *testing.T) {
	tests := map[string]struct {
		mutate func(*config.BridgeEcosystem)
		want   string
	}{
		"unknown discovery":          {func(e *config.BridgeEcosystem) { e.Discovery = "git" }, `unknown discovery "git"`},
		"unknown name_form":          {func(e *config.BridgeEcosystem) { e.NameForm = "dotted" }, `unknown name_form "dotted"`},
		"empty purl_type":            {func(e *config.BridgeEcosystem) { e.PurlType = "" }, "empty purl_type"},
		"maven needs group_artifact": {func(e *config.BridgeEcosystem) { e.NameForm = "bare" }, "discovery maven requires name_form group_artifact"},
		"bad index placeholder": {func(e *config.BridgeEcosystem) {
			e.Discovery, e.NameForm, e.IndexPathTemplate = "package_index", "bare", "{registry_url}/{nope}/{index_filename}"
		}, "unknown index_path_template placeholder {nope}"},
		"package_index needs signature suffix": {func(e *config.BridgeEcosystem) {
			e.Discovery, e.NameForm, e.SignatureSuffix = "package_index", "bare", ""
		}, "discovery package_index requires signature_suffix"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ecos := defaultSonatypeEcosystems()
			java := ecos["java"]
			tc.mutate(&java)
			ecos["java"] = java
			_, err := resolveSonatype(ecos, defaultSharedRegistry())
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestLoadConfig_SonatypeNoLayout(t *testing.T) {
	ecos := defaultSonatypeEcosystems()
	py := ecos["python"]
	py.Access = map[string]config.BridgeAccess{"remediated": {Enabled: true}}
	ecos["python"] = py
	set, err := resolveSonatype(ecos, defaultSharedRegistry())
	require.NoError(t, err)
	entry, err := set.lookup("python-remediated", false)
	require.NoError(t, err)
	assert.Empty(t, entry.Layout)
	assert.Empty(t, entry.CatalogRepo)
}

func TestLoadConfig_DisabledEntrySkipsChecks(t *testing.T) {
	ecos := defaultSonatypeEcosystems()
	ecos["golang"] = config.BridgeEcosystem{
		Discovery: "package_index", PurlType: "golang", NameForm: "bare", SignatureSuffix: ".asc",
		Access: map[string]config.BridgeAccess{"remediated": {Enabled: false}},
	}
	set, err := resolveSonatype(ecos, defaultSharedRegistry())
	require.NoError(t, err, "a disabled entry without a registry entry does not fail startup")
	_, err = set.lookup("golang-remediated", true)
	assert.Error(t, err, "an incomplete disabled entry is not available")
}

func TestEcosystemSet_Status(t *testing.T) {
	status := testEcosystems(testJavaEntry("https://r")).status()
	java, ok := status["java-remediated"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "https://r", java["registry_url"])
	assert.Equal(t, "maven", java["layout"])
	assert.NotContains(t, java, "registry_username")
}

func TestPartnerNewHandler_ResolvesEcosystems(t *testing.T) {
	saved := config.LoadedConfig
	t.Cleanup(func() { config.LoadedConfig = saved })

	config.LoadedConfig.Ecosystem = defaultSharedRegistry()
	config.LoadedConfig.JFrogBridge = config.JFrogBridge{Enabled: true, Ecosystems: defaultJFrogEcosystems()}
	config.LoadedConfig.SonatypeBridge = completeSonatypeBlock(true)
	config.LoadedConfig.SonatypeBridge.Ecosystems = defaultSonatypeEcosystems()
	config.LoadedConfig.Loaded = true

	jfrog, err := jfrogPartner.newHandler()
	require.NoError(t, err)
	assert.Equal(t, []string{"java-remediated", "python-remediated"}, jfrog.Ecosystems().eventTypes())

	sonatype, err := sonatypePartner.newHandler()
	require.NoError(t, err)
	assert.Equal(t, []string{"java-remediated", "python-remediated"}, sonatype.Ecosystems().eventTypes())

	// An enabled entry that fails a startup check stops the partner.
	ecos := defaultJFrogEcosystems()
	java := ecos["java"]
	java.Layout = "unknown"
	ecos["java"] = java
	config.LoadedConfig.JFrogBridge.Ecosystems = ecos
	_, err = jfrogPartner.newHandler()
	require.Error(t, err)
}

func TestLoadConfig_EmptyVEXURLFails(t *testing.T) {
	// Every discovery mode loads the VEX document from registry_vex_url.
	ecos := defaultSonatypeEcosystems()
	py := ecos["python"]
	py.Access = map[string]config.BridgeAccess{"remediated": {Enabled: true}}
	ecos["python"] = py
	shared := defaultSharedRegistry()
	reg := shared["python"]["remediated"]
	reg.RegistryVEXURL = ""
	shared["python"]["remediated"] = reg

	_, err := resolveSonatype(ecos, shared)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "python-remediated: empty registry_vex_url")
}

func TestLoadConfig_JFrogPyPIEnabled(t *testing.T) {
	ecos := defaultJFrogEcosystems()
	py := ecos["python"]
	py.Access = map[string]config.BridgeAccess{"remediated": {Enabled: true, CatalogRepo: "redhat-partner-pypi-lightwell"}}
	ecos["python"] = py
	set, err := resolveJFrog(ecos, defaultSharedRegistry())
	require.NoError(t, err)
	entry, err := set.lookup("python-remediated", false)
	require.NoError(t, err)
	assert.Equal(t, layoutPyPI, entry.Layout)
	assert.Equal(t, "https://packages.redhat.com/lightwell/python/remediated", entry.RegistryURL)
}
