package jfrog_bridge

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newPythonJFrogHandler builds a JFrog handler with java-remediated (Maven
// layout) and python-remediated (PyPI layout) routes sharing one client.
func newPythonJFrogHandler(javaReg, pyReg RegistryClient, client JFrogClient) *jfrogHandler {
	py := testPythonEntry(pyRegistryURL, true)
	py.Layout, py.CatalogRepo = layoutPyPI, "redhat-partner-pypi-lightwell"
	return newJFrogHandler(client, []jfrogRoute{
		{entry: testJavaEntry("https://registry.example/java"), registry: javaReg, jfrog: client},
		{entry: py, registry: pyReg, jfrog: client},
	})
}

func pyRepoPath(filename string) string {
	return "cryptography/" + escapePathSegment(filename)
}

func TestLayoutPypi_MatrixAndReindex(t *testing.T) {
	f := newPyFixture()
	client := newFakeJFrogClient()
	handler := newPythonJFrogHandler(newFakeRegistry(), f.registry(t), client)

	require.NoError(t, handler.Process(context.Background(), pyRemediation()))

	wheel := pyRepoPath(pyWheel)
	assert.Equal(t, []string{
		wheel,
		pyRepoPath(pyWheel + ".asc"),
		pyRepoPath(pySdist),
		pyRepoPath(pyMetadata),
		pyRepoPath(pySBOM),
		pyRepoPath(pySBOM + ".asc"),
		pyRepoPath(pyVEXName),
	}, client.order, "files, signatures, SBOM, then VEX; no POM or maven-metadata.xml")

	for _, p := range client.order {
		assert.Equal(t, map[string]string{"pypi.name": "cryptography", "pypi.version": pyVersion}, client.params[p], p)
	}
	for path, want := range map[string]uploadedObject{
		wheel:                        {f.files[pyWheel], "application/zip"},
		pyRepoPath(pyWheel + ".asc"): {testASCBody, "application/pgp-signature"},
		pyRepoPath(pySdist):          {f.files[pySdist], "application/gzip"},
		pyRepoPath(pyMetadata):       {f.files[pyMetadata], "text/plain"},
		pyRepoPath(pySBOM):           {pySBOMBody, "application/json"},
		pyRepoPath(pySBOM + ".asc"):  {testASCBody, "application/pgp-signature"},
		pyRepoPath(pyVEXName):        {pyVEXBody, "application/json"},
	} {
		assert.Equal(t, want.data, client.objects[path].data, path)
		assert.Equal(t, want.contentType, client.objects[path].contentType, path)
	}

	assert.Equal(t, map[string]map[string]string{
		wheel: {
			"catalog.name":                   "cryptography",
			"catalog.version":                pyVersion,
			"catalog.compatible_with":        "43.0.3",
			"catalog.vendor_remote_repo_url": pyRegistryURL,
		},
	}, client.properties, "catalog properties on each binary only, without a license")
	assert.Equal(t, []string{wheel}, client.verified)

	assert.Equal(t, 1, client.reindexes)
	assert.Equal(t, "reindex", client.calls[len(client.calls)-1], "reindex runs once, after every upload")
}

func TestLayoutPypi_EachBinaryGetsPropertiesAndVerify(t *testing.T) {
	f := newPyFixture()
	second := "cryptography-43.0.3+rhlw.1-cp39-abi3-manylinux_2_28_aarch64.whl"
	f.files[second] = []byte("arm-wheel")
	f.files[second+".asc"] = testASCBody
	f.index.Files = append(f.index.Files, packageIndexFile{Role: roleBinary, Filename: second, SHA256: sha256Hex([]byte("arm-wheel"))})
	client := newFakeJFrogClient()

	require.NoError(t, newPythonJFrogHandler(newFakeRegistry(), f.registry(t), client).Process(context.Background(), pyRemediation()))

	assert.ElementsMatch(t, []string{pyRepoPath(pyWheel), pyRepoPath(second)}, client.verified)
	assert.Len(t, client.properties, 2)
	assert.Equal(t, 1, client.reindexes)
}

func TestLayoutPypi_UploadFailureSkipsReindex(t *testing.T) {
	client := newFakeJFrogClient()
	client.uploadErr = errors.New("HTTP 500")

	err := newPythonJFrogHandler(newFakeRegistry(), newPyFixture().registry(t), client).Process(context.Background(), pyRemediation())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "upload "+pyWheel)
	assert.Zero(t, client.reindexes)
	assert.NotContains(t, client.calls, "reindex")
}

func TestLayoutPypi_ReindexFailure(t *testing.T) {
	client := newFakeJFrogClient()
	client.reindexErr = errors.New("HTTP 403")

	err := newPythonJFrogHandler(newFakeRegistry(), newPyFixture().registry(t), client).Process(context.Background(), pyRemediation())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reindex")
}

func TestLayoutPypi_ReservedName(t *testing.T) {
	client := newFakeJFrogClient()
	handler := newPythonJFrogHandler(newFakeRegistry(), newFakeRegistry(), client)
	err := handler.deliverPyPI(context.Background(), handler.routes["python-remediated"], pyRemediation(),
		&FileSet{Name: "simple", Version: "1.0"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reserved")
	assert.Empty(t, client.order)
}

func TestLayoutPypi_EmbargoedNotUploaded(t *testing.T) {
	reg := newPyFixture().registry(t)
	reg.osv = []OSVRecord{{CVEID: "LTWL-0001"}}
	client := newFakeJFrogClient()

	err := newPythonJFrogHandler(newFakeRegistry(), reg, client).Process(context.Background(), pyRemediation())
	var embargoErr *EmbargoError
	require.True(t, errors.As(err, &embargoErr), "got %v", err)
	assert.Empty(t, client.order)
	assert.Zero(t, client.reindexes)
}

func TestMavenLayout_Unchanged(t *testing.T) {
	// A Java message through a handler that also serves python-remediated
	// keeps the Maven uploads and never reindexes or sends matrix parameters.
	javaReg := newFakeRegistry()
	client := newFakeJFrogClient()
	handler := newPythonJFrogHandler(javaReg, newPyFixture().registry(t), client)

	require.NoError(t, handler.Process(context.Background(), springRemediation()))

	base := "org/springframework/spring-core/5.3.18.rhlw-00003"
	assert.Equal(t, []string{
		base + "/spring-core-5.3.18.rhlw-00003.jar",
		base + "/spring-core-5.3.18.rhlw-00003.pom",
		base + "/sbom/spring-core-5.3.18.rhlw-00003.bom.json",
		base + "/sbom/spring-core-5.3.18.rhlw-00003.bom.json.asc",
		base + "/vex/spring-core-5.3.18.rhlw-00003.bom.json",
		"org/springframework/spring-core/maven-metadata.xml",
	}, client.order)
	assert.Equal(t, "Apache-2.0", client.properties[base+"/spring-core-5.3.18.rhlw-00003.jar"]["license"])
	assert.Empty(t, client.params)
	assert.Zero(t, client.reindexes)
}

func TestJFrog_PythonConsumeClaim(t *testing.T) {
	reg := prometheus.NewRegistry()
	client := newFakeJFrogClient()
	handler := newTestBridgeHandler(newPythonJFrogHandler(newFakeRegistry(), newPyFixture().registry(t), client), reg)

	session := &mockConsumerGroupSession{ctx: context.Background()}
	require.NoError(t, handler.ConsumeClaim(session, claimWith(pythonPayload)))

	assert.Len(t, session.marked, 1)
	assert.Contains(t, client.objects, pyRepoPath(pyWheel))
	assert.Equal(t, 1, client.reindexes)
	assert.Equal(t, float64(1), counterValue(t, reg, "content_sources_bridge_messages_processed_total", jfrogPartnerName))
}

func TestCatalogName(t *testing.T) {
	assert.Equal(t, "org.springframework:spring-core", catalogName(nameFormGroupArtifact, "org.springframework", "spring-core"))
	assert.Equal(t, "cryptography", catalogName(nameFormBare, "", "cryptography"))
	assert.Equal(t, "lodash", catalogName(nameFormNPM, "", "lodash"))
	assert.Equal(t, "@types/node", catalogName(nameFormNPM, "@types", "node"))
}

func TestJFrogClient_UploadFileWithParams(t *testing.T) {
	var mu sync.Mutex
	var gotURI, gotMethod, gotType string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotURI, gotMethod, gotType = r.RequestURI, r.Method, r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()

	client := &httpJFrogClient{httpClient: server.Client(), catalogURL: server.URL, catalogRepo: "pypi-repo", token: "t"}
	err := client.UploadFileWithParams(context.Background(), pyRepoPath(pyWheel),
		map[string]string{"pypi.version": pyVersion, "pypi.name": "cryptography"}, []byte("whl"), "application/zip")
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, http.MethodPut, gotMethod)
	assert.Equal(t, "application/zip", gotType)
	assert.Equal(t,
		"/artifactory/pypi-repo;pypi.name=cryptography;pypi.version=43.0.3%2Brhlw.1/cryptography/cryptography-43.0.3%2Brhlw.1-cp39-abi3-manylinux_2_28_x86_64.whl",
		gotURI)
}

func TestJFrogClient_ReindexPyPI(t *testing.T) {
	var gotURI, gotMethod, gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURI, gotMethod, gotAuth = r.RequestURI, r.Method, r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := &httpJFrogClient{httpClient: server.Client(), catalogURL: server.URL, catalogRepo: "pypi-repo", token: "t"}
	require.NoError(t, client.ReindexPyPI(context.Background()))
	assert.Equal(t, http.MethodPost, gotMethod)
	assert.Equal(t, "/artifactory/api/pypi/pypi-repo/reindex", gotURI)
	assert.Equal(t, "Bearer t", gotAuth)
}

func TestJFrogClient_ReindexPyPIFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()

	client := &httpJFrogClient{httpClient: server.Client(), catalogURL: server.URL, catalogRepo: "pypi-repo"}
	err := client.ReindexPyPI(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 403")
}

func TestJFrogClient_PyPIPathKeepsEscapedPlus(t *testing.T) {
	var uris []string
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		uris = append(uris, r.RequestURI)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := &httpJFrogClient{httpClient: server.Client(), catalogURL: server.URL, catalogRepo: "pypi-repo"}
	path := pyRepoPath(pyWheel)
	require.NoError(t, client.SetProperties(context.Background(), path, map[string]string{"catalog.name": "cryptography"}))
	require.NoError(t, client.VerifyDelivery(context.Background(), path))

	mu.Lock()
	defer mu.Unlock()
	want := "/artifactory/api/storage/pypi-repo/cryptography/cryptography-43.0.3%2Brhlw.1-cp39-abi3-manylinux_2_28_x86_64.whl"
	require.Len(t, uris, 2)
	assert.Equal(t, want+"?properties=catalog.name=cryptography", uris[0])
	assert.Equal(t, want, uris[1])
}
