package jfrog_bridge

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	pyRegistryURL = "https://registry.example/lightwell/python/remediated"
	pyVersion     = "43.0.3+rhlw.1"
	pyDir         = pyRegistryURL + "/cryptography/43.0.3%2Brhlw.1"
	pyIndexURL    = pyDir + "/" + packageIndexFilename
	pySBOMUUID    = "8a4b6c1d-2e9f-4a7b-b3c5-6d8e0f1a2b3c"
	pyWheel       = "cryptography-43.0.3+rhlw.1-cp39-abi3-manylinux_2_28_x86_64.whl"
	pySdist       = "cryptography-43.0.3+rhlw.1.tar.gz"
	pyMetadata    = pyWheel + ".metadata"
	pySBOM        = "cryptography-43.0.3+rhlw.1.bom.json"
	pyVEX         = "cryptography-43.0.3+rhlw.1.vex.json"
)

var (
	pySBOMBody = []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:` + pySBOMUUID + `","metadata":{"timestamp":"2026-12-01T09:00:00Z","component":{"type":"library","name":"cryptography","version":"43.0.3+rhlw.1","purl":"pkg:pypi/cryptography@43.0.3%2Brhlw.1"}}}`)
	pyVEXBody  = []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:11111111-0000-0000-0000-000000000000","metadata":{"timestamp":"2026-12-01T10:00:00Z","component":{"purl":"pkg:pypi/cryptography@43.0.3%2Brhlw.1"}},"vulnerabilities":[{"id":"CVE-2024-12797","analysis":{"state":"resolved"},"affects":[{"ref":"urn:cdx:` + pySBOMUUID + `/1#pkg:pypi/cryptography@43.0.3%2Brhlw.1"}]}]}`)
)

// pyFixture is a python-remediated release served by a fakeRegistry.
type pyFixture struct {
	files map[string][]byte // file name → bytes (signatures included)
	index packageIndex
}

func newPyFixture() *pyFixture {
	f := &pyFixture{
		files: map[string][]byte{
			pyWheel:          []byte("wheel-bytes"),
			pyWheel + ".asc": testASCBody,
			pySdist:          []byte("sdist-bytes"),
			pyMetadata:       []byte("Metadata-Version: 2.1\n"),
			pySBOM:           pySBOMBody,
			pySBOM + ".asc":  testASCBody,
			pyVEX:            pyVEXBody,
			pyVEX + ".asc":   testASCBody,
		},
	}
	f.index = packageIndex{
		SchemaVersion: 1,
		Name:          "cryptography",
		Version:       pyVersion,
		Purl:          "pkg:pypi/cryptography@43.0.3%2Brhlw.1",
	}
	for _, file := range []struct {
		role FileRole
		name string
	}{
		{roleBinary, pyWheel}, {roleSource, pySdist}, {roleExtra, pyMetadata}, {roleSBOM, pySBOM}, {roleVEX, pyVEX},
	} {
		f.index.Files = append(f.index.Files, packageIndexFile{Role: file.role, Filename: file.name, SHA256: sha256Hex(f.files[file.name])})
	}
	return f
}

func (f *pyFixture) registry(t *testing.T) *fakeRegistry {
	t.Helper()
	indexData, err := json.Marshal(f.index)
	require.NoError(t, err)
	reg := newFakeRegistry()
	reg.osv = []OSVRecord{{CVEID: "CVE-2024-12797"}}
	reg.urls = map[string][]byte{pyIndexURL: indexData}
	for name, data := range f.files {
		reg.urls[pyDir+"/"+escapePathSegment(name)] = data
	}
	return reg
}

func pyRemediation() Remediation {
	return Remediation{
		EventType:   "python-remediated",
		Name:        "cryptography",
		Version:     pyVersion,
		BaseVersion: "43.0.3",
		CVEsFixed:   []string{"CVE-2024-12797"},
	}
}

func fetchPy(t *testing.T, reg RegistryClient, entry ecosystemEntry, rem Remediation) (*FileSet, error) {
	t.Helper()
	return fetchFileSet(context.Background(), "test", reg, entry, rem, fetchOptions{})
}

func TestPackageIndex_Fetch(t *testing.T) {
	reg := newPyFixture().registry(t)
	fs, err := fetchPy(t, reg, testPythonEntry(pyRegistryURL, true), pyRemediation())
	require.NoError(t, err)

	require.Len(t, fs.Files, 3)
	assert.Equal(t, FetchedFile{Role: roleBinary, Filename: pyWheel, Data: []byte("wheel-bytes"), SHA256: sha256Hex([]byte("wheel-bytes")), Signature: testASCBody}, fs.Files[0])
	assert.Equal(t, roleSource, fs.Files[1].Role)
	assert.Equal(t, pySdist, fs.Files[1].Filename)
	assert.Nil(t, fs.Files[1].Signature, "source files need no signature")
	assert.Equal(t, roleExtra, fs.Files[2].Role)
	assert.Nil(t, fs.Files[2].Signature, "extra files need no signature")

	assert.Equal(t, pySBOMBody, fs.SBOM.Data)
	assert.Equal(t, testASCBody, fs.SBOM.Signature)
	assert.Equal(t, "urn:uuid:"+pySBOMUUID, fs.SBOMSerial)
	assert.Equal(t, pyVEXBody, fs.VEX.Data)
	assert.Equal(t, testASCBody, fs.VEX.Signature)
	assert.Equal(t, "CVE-2024-12797", fs.VEXCVEID)
	assert.Equal(t, "2026-12-01T10:00:00Z", fs.VEXTimestamp)

	assert.Equal(t, "python-remediated", fs.EventType)
	assert.Equal(t, "pypi", fs.PurlType)
	assert.Equal(t, pyRegistryURL, fs.RegistryURL)
	assert.Equal(t, packageRef{PurlType: "pypi", Name: "cryptography"}, reg.osvRef)
	assert.Zero(t, reg.vexCalls, "an empty registry_vex_url takes the VEX from the index")
	assert.Zero(t, reg.fetchJARs)
	for _, u := range reg.urlCalls {
		assert.NotRegexp(t, `\.sha(256|512)$`, u)
	}
}

func TestPackageIndex_MissingSignature(t *testing.T) {
	for _, name := range []string{pySBOM + ".asc", pyWheel + ".asc", pyVEX + ".asc"} {
		t.Run(name, func(t *testing.T) {
			f := newPyFixture()
			delete(f.files, name)
			_, err := fetchPy(t, f.registry(t), testPythonEntry(pyRegistryURL, true), pyRemediation())
			require.Error(t, err)
			assert.Contains(t, err.Error(), "fetch signature "+name)
		})
	}
}

func TestPackageIndex_HashMismatch(t *testing.T) {
	f := newPyFixture()
	f.files[pyWheel] = []byte("tampered")
	_, err := fetchPy(t, f.registry(t), testPythonEntry(pyRegistryURL, true), pyRemediation())
	var checksumErr *ChecksumMismatchError
	require.True(t, errors.As(err, &checksumErr), "got %v", err)

	rem := pyRemediation()
	rem.Checksums = map[string]string{pyWheel: "0000000000000000000000000000000000000000000000000000000000000000"}
	_, err = fetchPy(t, newPyFixture().registry(t), testPythonEntry(pyRegistryURL, true), rem)
	require.True(t, errors.As(err, &checksumErr), "an event checksum that differs from the index must fail, got %v", err)

	rem.Checksums = map[string]string{pyWheel: sha256Hex([]byte("wheel-bytes"))}
	_, err = fetchPy(t, newPyFixture().registry(t), testPythonEntry(pyRegistryURL, true), rem)
	require.NoError(t, err)
}

func TestPackageIndex_MissingFile(t *testing.T) {
	f := newPyFixture()
	delete(f.files, pySdist)
	_, err := fetchPy(t, f.registry(t), testPythonEntry(pyRegistryURL, true), pyRemediation())
	require.Error(t, err)
	var checksumErr *ChecksumMismatchError
	assert.False(t, errors.As(err, &checksumErr), "a missing file is a retryable fetch error")
	assert.Contains(t, err.Error(), "fetch "+pySdist)
}

func TestPackageIndex_VexSource(t *testing.T) {
	entry := testPythonEntry(pyRegistryURL, true)
	entry.RegistryVEXURL = "https://registry.example/lightwell/vex/python/remediated"

	_, err := fetchPy(t, newPyFixture().registry(t), entry, pyRemediation())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "want 0 when registry_vex_url is set")

	f := newPyFixture()
	f.index.Files = f.index.Files[:4] // drop the vex entry
	reg := f.registry(t)
	fs, err := fetchPy(t, reg, entry, pyRemediation())
	require.NoError(t, err)
	assert.Equal(t, 1, reg.vexCalls, "registry_vex_url set loads the VEX from PULP_MANIFEST")
	assert.Equal(t, reg.vex.Data, fs.VEX.Data)
	assert.Equal(t, packageRef{PurlType: "pypi", Name: "cryptography"}, reg.osvRef)

	_, err = fetchPy(t, f.registry(t), testPythonEntry(pyRegistryURL, true), pyRemediation())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "want 1 when registry_vex_url is empty")
}

func TestPackageIndex_InvalidIndex(t *testing.T) {
	tests := map[string]struct {
		mutate func(*packageIndex)
		want   string
	}{
		"schema version": {func(i *packageIndex) { i.SchemaVersion = 2 }, "schema_version"},
		"name":           {func(i *packageIndex) { i.Name = "requests" }, "name"},
		"version":        {func(i *packageIndex) { i.Version = "43.0.3" }, "version"},
		"purl type":      {func(i *packageIndex) { i.Purl = "pkg:maven/x/cryptography@43.0.3%2Brhlw.1" }, "purl"},
		"purl version":   {func(i *packageIndex) { i.Purl = "pkg:pypi/cryptography@43.0.3" }, "purl"},
		"unknown role":   {func(i *packageIndex) { i.Files[2].Role = "docs" }, "unknown role"},
		"missing sha":    {func(i *packageIndex) { i.Files[1].SHA256 = "" }, "no valid sha256"},
		"upper sha":      {func(i *packageIndex) { i.Files[1].SHA256 = "AB" + i.Files[1].SHA256[2:] }, "no valid sha256"},
		"no binary":      {func(i *packageIndex) { i.Files[0].Role = roleExtra }, "no binary"},
		"two sboms":      {func(i *packageIndex) { i.Files[2].Role = roleSBOM }, "2 sbom files"},
		"path":           {func(i *packageIndex) { i.Files[1].Filename = "../x.tar.gz" }, "not a plain file name"},
		"duplicate":      {func(i *packageIndex) { i.Files[1].Filename = pyWheel }, "listed twice"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			f := newPyFixture()
			tc.mutate(&f.index)
			reg := f.registry(t)
			_, err := fetchPy(t, reg, testPythonEntry(pyRegistryURL, true), pyRemediation())
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.Equal(t, []string{pyIndexURL}, reg.urlCalls, "nothing is downloaded after a bad index")
		})
	}
}

func TestPackageIndex_NormalizedName(t *testing.T) {
	f := newPyFixture()
	f.index.Name = "Cryptography"
	rem := pyRemediation()
	_, err := fetchPy(t, f.registry(t), testPythonEntry(pyRegistryURL, true), rem)
	require.NoError(t, err)
}

func TestPackageIndex_EmbargoBeforeDownload(t *testing.T) {
	reg := newPyFixture().registry(t)
	reg.osv = []OSVRecord{{CVEID: "LTWL-0001"}}
	_, err := fetchPy(t, reg, testPythonEntry(pyRegistryURL, true), pyRemediation())
	var embargoErr *EmbargoError
	require.True(t, errors.As(err, &embargoErr), "got %v", err)
	assert.Equal(t, []string{pyIndexURL}, reg.urlCalls, "embargoed packages are not downloaded")
}

func TestPackageIndex_VEXMustMatchSBOM(t *testing.T) {
	f := newPyFixture()
	other := []byte(`{"metadata":{"timestamp":"2026-12-01T10:00:00Z"},"vulnerabilities":[{"id":"CVE-2024-12797","affects":[{"ref":"urn:cdx:99999999-0000-0000-0000-000000000000/1#x"}]}]}`)
	f.files[pyVEX] = other
	f.index.Files[4].SHA256 = sha256Hex(other)
	_, err := fetchPy(t, f.registry(t), testPythonEntry(pyRegistryURL, true), pyRemediation())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match SBOM")
}

func TestFileSet_VEXFromDocument(t *testing.T) {
	f := newPyFixture()
	multi := []byte(`{"metadata":{"timestamp":"2026-12-01T10:00:00+02:00"},"vulnerabilities":[{"id":"CVE-2024-1","affects":[{"ref":"urn:cdx:` + pySBOMUUID + `/1#x"}]},{"id":"CVE-2024-2"}]}`)
	f.files[pyVEX] = multi
	f.index.Files[4].SHA256 = sha256Hex(multi)
	fs, err := fetchPy(t, f.registry(t), testPythonEntry(pyRegistryURL, true), pyRemediation())
	require.NoError(t, err)
	assert.Empty(t, fs.VEXCVEID, "a multi-CVE document has no single CVE ID")
	assert.Equal(t, "2026-12-01T10:00:00+02:00", fs.VEXTimestamp)

	noTime := []byte(`{"vulnerabilities":[{"id":"CVE-2024-1","affects":[{"ref":"urn:cdx:` + pySBOMUUID + `/1#x"}]}]}`)
	f.files[pyVEX] = noTime
	f.index.Files[4].SHA256 = sha256Hex(noTime)
	_, err = fetchPy(t, f.registry(t), testPythonEntry(pyRegistryURL, true), pyRemediation())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "metadata.timestamp")
}

func TestPackageIndexURL(t *testing.T) {
	tests := map[string]struct {
		entry ecosystemEntry
		rem   Remediation
		want  string
	}{
		"bare pypi": {
			testPythonEntry(pyRegistryURL+"/", true), pyRemediation(), pyIndexURL,
		},
		"bare go module path": {
			ecosystemEntry{NameForm: nameFormBare, registryConfig: registryConfig{RegistryURL: "https://r/golang/remediated"}},
			Remediation{Name: "github.com/org/module", Version: "v1.2.3"},
			"https://r/golang/remediated/github.com/org/module/v1.2.3/PACKAGE_INDEX.json",
		},
		"npm scoped": {
			ecosystemEntry{NameForm: nameFormNPM, registryConfig: registryConfig{RegistryURL: "https://r/npm"}},
			Remediation{Namespace: "@types", Name: "node", Version: "1.0.0"},
			"https://r/npm/types/node/1.0.0/PACKAGE_INDEX.json",
		},
		"npm unscoped": {
			ecosystemEntry{NameForm: nameFormNPM, registryConfig: registryConfig{RegistryURL: "https://r/npm"}},
			Remediation{Name: "lodash", Version: "4.17.21"},
			"https://r/npm/lodash/4.17.21/PACKAGE_INDEX.json",
		},
		"group_artifact": {
			ecosystemEntry{NameForm: nameFormGroupArtifact, registryConfig: registryConfig{RegistryURL: "https://r/java"}},
			Remediation{Namespace: "org.springframework", Name: "spring-core", Version: "5.3.18.rhlw-00003"},
			"https://r/java/org/springframework/spring-core/5.3.18.rhlw-00003/PACKAGE_INDEX.json",
		},
		"template": {
			ecosystemEntry{
				NameForm: nameFormBare, IndexPathTemplate: "{registry_url}/simple/{name}/{version}/{index_filename}",
				registryConfig: registryConfig{RegistryURL: "https://r/py"},
			},
			pyRemediation(),
			"https://r/py/simple/cryptography/43.0.3%2Brhlw.1/PACKAGE_INDEX.json",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, packageIndexURL(tc.entry, tc.rem))
		})
	}
}

func TestFileSet_MavenRoles(t *testing.T) {
	reg := newFakeRegistry()
	reg.classifiers = map[string][]byte{"sources": []byte("src"), "javadoc": []byte("doc")}

	fs, err := fetchFileSet(context.Background(), "test", reg, testJavaEntry("https://r/java"), springRemediation(), fetchOptions{classifiers: true})
	require.NoError(t, err)

	var got [][2]string
	for _, f := range fs.Files {
		got = append(got, [2]string{string(f.Role), f.Filename})
	}
	assert.Equal(t, [][2]string{
		{"binary", "spring-core-5.3.18.rhlw-00003.jar"},
		{"extra", "spring-core-5.3.18.rhlw-00003.pom"},
		{"source", "spring-core-5.3.18.rhlw-00003-sources.jar"},
		{"extra", "spring-core-5.3.18.rhlw-00003-javadoc.jar"},
	}, got)
	assert.Equal(t, "spring-core-5.3.18.rhlw-00003.bom.json", fs.SBOM.Filename)
	assert.Equal(t, testASCBody, fs.SBOM.Signature)
	assert.Equal(t, "CVE-2025-41249", fs.VEXCVEID)
	assert.Equal(t, testVEXTimestamp, fs.VEXTimestamp)
	assert.Equal(t, "https://r/java", fs.RegistryURL)
	assert.Equal(t, mavenRef("org.springframework", "spring-core"), reg.osvRef)

	reg = newFakeRegistry()
	fs, err = fetchFileSet(context.Background(), "test", reg, testJavaEntry(""), springRemediation(), fetchOptions{})
	require.NoError(t, err)
	assert.Len(t, fs.Files, 2)
	assert.Empty(t, reg.classifierCalls, "classifiers are fetched only when requested")
}
