package jfrog_bridge

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseBOMCoordinates(t *testing.T) {
	rem := Remediation{Namespace: "org.springframework", Name: "spring-core", Version: "5.3.18.rhlw-00010"}
	sbom := []byte(`{
	  "bomFormat": "CycloneDX",
	  "specVersion": "1.7",
	  "metadata": {"timestamp": "2026-11-04T17:26:03Z"},
	  "components": [{
	    "type": "library",
	    "bom-ref": "pkg:maven/org.springframework/spring-core@5.3.18.rhlw-00010",
	    "group": "org.springframework",
	    "name": "spring-core",
	    "version": "5.3.18.rhlw-00010",
	    "purl": "pkg:maven/org.springframework/spring-core@5.3.18.rhlw-00010?repository_url=https://packages.redhat.com/lightwell/java/remediated/&type=jar"
	  }]
	}`)
	coords, err := parseBOMCoordinates(sbom, rem, purlTypeMaven)
	require.NoError(t, err)
	assert.Equal(t, bomCoordinates{
		Ecosystem: "maven",
		Namespace: "org.springframework",
		Name:      "spring-core",
		Version:   "5.3.18.rhlw-00010",
	}, coords)
	assert.Equal(t, "packages/maven/org.springframework/spring-core/5.3.18.rhlw-00010", bundleBasePath(coords))
}

func TestParseBOMCoordinates_ComponentsMultipleMatchByGAV(t *testing.T) {
	rem := Remediation{Namespace: "org.springframework", Name: "spring-core", Version: "5.3.18.rhlw-00010"}
	sbom := []byte(`{"components":[
	  {"group":"org.springframework","name":"spring-core","version":"5.3.18.rhlw-00010","purl":"pkg:maven/org.springframework/spring-core@5.3.18.rhlw-00010"},
	  {"group":"commons-io","name":"commons-io","version":"2.11.0","purl":"pkg:maven/commons-io/commons-io@2.11.0"}
	]}`)
	coords, err := parseBOMCoordinates(sbom, rem, purlTypeMaven)
	require.NoError(t, err)
	assert.Equal(t, "spring-core", coords.Name)
}

func TestParseBOMCoordinates_GroupWinsOverPurlNamespace(t *testing.T) {
	rem := Remediation{Namespace: "org.springframework", Name: "spring-core", Version: "1.0"}
	sbom := []byte(`{"components":[{"group":"org.springframework","name":"spring-core","version":"1.0","purl":"pkg:maven/org.other/spring-core@1.0"}]}`)
	coords, err := parseBOMCoordinates(sbom, rem, purlTypeMaven)
	require.NoError(t, err)
	assert.Equal(t, "org.springframework", coords.Namespace)
}

func TestParseBOMCoordinates_EmptyGroupOmitsNamespace(t *testing.T) {
	rem := Remediation{Name: "flask", Version: "3.0.3"}
	sbom := []byte(`{"components":[{"name":"flask","version":"3.0.3","purl":"pkg:pypi/flask@3.0.3"}]}`)
	coords, err := parseBOMCoordinates(sbom, rem, "pypi")
	require.NoError(t, err)
	assert.Equal(t, "packages/pypi/flask/3.0.3", bundleBasePath(coords))
}

func TestParseBOMCoordinates_Errors(t *testing.T) {
	rem := Remediation{Namespace: "g", Name: "n", Version: "1"}
	tests := map[string]struct {
		sbom string
		want string
	}{
		"invalid json":      {`not json`, "parse SBOM"},
		"no components":     {`{"bomFormat":"CycloneDX"}`, "SBOM has no components"},
		"missing purl":      {`{"components":[{"group":"g","name":"n","version":"1"}]}`, "purl is missing"},
		"missing name":      {`{"components":[{"group":"g","version":"1","purl":"pkg:maven/g/n@1"}]}`, "name is missing"},
		"missing version":   {`{"components":[{"group":"g","name":"n","purl":"pkg:maven/g/n@1"}]}`, "version is missing"},
		"bad purl":          {`{"components":[{"group":"g","name":"n","version":"1","purl":"maven:g:n"}]}`, "purl"},
		"traversal":         {`{"components":[{"group":"g","name":"..","version":"1","purl":"pkg:maven/g/n@1"}]}`, "not a valid path segment"},
		"slash in group":    {`{"components":[{"group":"g/h","name":"n","version":"1","purl":"pkg:maven/g/n@1"}]}`, "not a valid path segment"},
		"no gav match":      {`{"components":[{"group":"o","name":"other","version":"9","purl":"pkg:maven/o/other@9"},{"group":"p","name":"third","version":"8","purl":"pkg:maven/p/third@8"}]}`, "no entry in components"},
		"ambiguous matches": {`{"components":[{"group":"g","name":"n","version":"1","purl":"pkg:maven/g/n@1"},{"name":"n","version":"1","purl":"pkg:maven/g/n@1"}]}`, "2 entries in components"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := parseBOMCoordinates([]byte(tc.sbom), rem, purlTypeMaven)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestValidateCoordinates(t *testing.T) {
	rem := Remediation{Namespace: "org.springframework", Name: "spring-core", Version: "5.3.18.rhlw-00003"}
	ok := bomCoordinates{Ecosystem: "maven", Namespace: "org.springframework", Name: "spring-core", Version: "5.3.18.rhlw-00003"}
	assert.NoError(t, validateCoordinates(ok, rem, purlTypeMaven))

	noGroup := ok
	noGroup.Namespace = ""
	assert.NoError(t, validateCoordinates(noGroup, rem, purlTypeMaven), "empty group is not compared")

	badName := ok
	badName.Name = "spring-beans"
	assert.ErrorContains(t, validateCoordinates(badName, rem, purlTypeMaven), "name")

	badVersion := ok
	badVersion.Version = "5.3.18.rhlw-00004"
	assert.ErrorContains(t, validateCoordinates(badVersion, rem, purlTypeMaven), "version")

	badGroup := ok
	badGroup.Namespace = "org.other"
	assert.ErrorContains(t, validateCoordinates(badGroup, rem, purlTypeMaven), "group")
}

func TestParseBOMCoordinates_MetadataComponent(t *testing.T) {
	rem := Remediation{Name: "cryptography", Version: "43.0.3+rhlw.1"}
	sbom := []byte(`{
	  "metadata": {"component": {"type":"library","name":"cryptography","version":"43.0.3+rhlw.1","purl":"pkg:pypi/cryptography@43.0.3%2Brhlw.1"}},
	  "components": [
	    {"name":"cffi","version":"1.17.1","purl":"pkg:pypi/cffi@1.17.1"}
	  ]
	}`)
	coords, err := parseBOMCoordinates(sbom, rem, "pypi")
	require.NoError(t, err)
	assert.Equal(t, bomCoordinates{Ecosystem: "pypi", Name: "cryptography", Version: "43.0.3+rhlw.1"}, coords)
	assert.Equal(t, "packages/pypi/cryptography/43.0.3+rhlw.1", bundleBasePath(coords))
}

func TestParseBOMCoordinates_MetadataComponentOnly(t *testing.T) {
	rem := Remediation{Name: "cryptography", Version: "43.0.3+rhlw.1"}
	sbom := []byte(`{"metadata":{"component":{"name":"cryptography","version":"43.0.3+rhlw.1","purl":"pkg:pypi/cryptography@43.0.3%2Brhlw.1"}}}`)
	coords, err := parseBOMCoordinates(sbom, rem, "pypi")
	require.NoError(t, err)
	assert.Equal(t, "cryptography", coords.Name)
}

func TestParseBOMCoordinates_OtherMetadataComponentUsesComponents(t *testing.T) {
	// A metadata.component that names something else (e.g. the build) is
	// not the subject; the components array is used, as before.
	rem := Remediation{Namespace: "org.springframework", Name: "spring-core", Version: "1.0"}
	sbom := []byte(`{
	  "metadata": {"component": {"name":"build-tool","version":"9","purl":"pkg:generic/build-tool@9"}},
	  "components": [{"group":"org.springframework","name":"spring-core","version":"1.0","purl":"pkg:maven/org.springframework/spring-core@1.0"}]
	}`)
	coords, err := parseBOMCoordinates(sbom, rem, purlTypeMaven)
	require.NoError(t, err)
	assert.Equal(t, "spring-core", coords.Name)

	_, err = parseBOMCoordinates([]byte(`{"metadata":{"component":{"name":"build-tool","version":"9","purl":"pkg:generic/build-tool@9"}}}`), rem, purlTypeMaven)
	assert.ErrorContains(t, err, "SBOM has no components")
}

func TestParseBOMCoordinates_PypiNameNormalization(t *testing.T) {
	// The SBOM publishes "PyAthena"; the notification says "pyathena". They
	// are the same PyPI project. Paths keep the name as published.
	rem := Remediation{Name: "pyathena", Version: "3.33.0+rhlw.1"}
	sbom := []byte(`{"components":[
	  {"name":"PyAthena","version":"3.33.0+rhlw.1","purl":"pkg:pypi/pyathena@3.33.0%2Brhlw.1"},
	  {"name":"boto3","version":"1.35.0","purl":"pkg:pypi/boto3@1.35.0"}
	]}`)
	coords, err := parseBOMCoordinates(sbom, rem, "pypi")
	require.NoError(t, err)
	assert.Equal(t, "PyAthena", coords.Name)
	require.NoError(t, validateCoordinates(coords, rem, "pypi"))
	assert.Equal(t, "packages/pypi/PyAthena/3.33.0+rhlw.1", bundleBasePath(coords))

	assert.Error(t, validateCoordinates(coords, rem, purlTypeMaven), "maven names compare exactly")
}

func TestValidateCoordinates_PurlType(t *testing.T) {
	rem := Remediation{Name: "cryptography", Version: "1"}
	coords := bomCoordinates{Ecosystem: "maven", Name: "cryptography", Version: "1"}
	assert.ErrorContains(t, validateCoordinates(coords, rem, "pypi"), "purl type")
	coords.Ecosystem = "pypi"
	assert.NoError(t, validateCoordinates(coords, rem, "pypi"))
}
