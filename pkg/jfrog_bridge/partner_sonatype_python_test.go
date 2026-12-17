package jfrog_bridge

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const pyKeyBase = "packages/pypi/cryptography/43.0.3+rhlw.1/cryptography-43.0.3+rhlw.1"

// newPythonSonatypeHandler builds a Sonatype handler with java-remediated
// and python-remediated routes. The python route uses reg.
func newPythonSonatypeHandler(reg RegistryClient, uploader S3Uploader) *sonatypeHandler {
	java := testJavaEntry("")
	java.Layout, java.CatalogRepo = "", ""
	return newSonatypeHandler(uploader, []sonatypeRoute{
		{entry: java, registry: newFakeRegistry()},
		{entry: testPythonEntry(pyRegistryURL, true), registry: reg},
	})
}

// zipEntryNames returns the entry names of a zip archive in archive order.
func zipEntryNames(t *testing.T, data []byte) []string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	names := make([]string, 0, len(zr.File))
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	return names
}

func TestSonatype_PythonBundle(t *testing.T) {
	f := newPyFixture()
	uploader := newFakeS3Uploader()
	handler := newPythonSonatypeHandler(f.registry(t), uploader)

	require.NoError(t, handler.Process(context.Background(), pyRemediation()))

	zipKey := pyKeyBase + ".zip"
	vexKey := "vex/CVE-2024-12797-2026-12-01T10:00:00Z.bom.json"
	assert.Equal(t, []string{
		zipKey,
		pyKeyBase + ".bom.json.asc",
		vexKey,
		pyKeyBase + ".bom.json",
	}, uploader.order, "SBOM must be uploaded last")

	bundle := uploader.objects[zipKey]
	assert.Equal(t, "application/zip", bundle.contentType)
	assert.Equal(t, []string{pyWheel, pySdist, pyMetadata}, zipEntryNames(t, bundle.data),
		"the zip holds every binary, source, and extra file in index order")
	assert.Equal(t, map[string][]byte{
		pyWheel:    f.files[pyWheel],
		pySdist:    f.files[pySdist],
		pyMetadata: f.files[pyMetadata],
	}, readZip(t, bundle.data), "no signatures, SBOM, or VEX in the zip")

	expected := map[string]uploadedObject{
		pyKeyBase + ".bom.json":     {pySBOMBody, "application/json"},
		pyKeyBase + ".bom.json.asc": {testASCBody, "application/pgp-signature"},
		vexKey:                      {pyVEXBody, "application/json"},
	}
	for key, want := range expected {
		got, ok := uploader.objects[key]
		require.True(t, ok, "expected %s to be uploaded", key)
		assert.Equal(t, want.data, got.data, key)
		assert.Equal(t, want.contentType, got.contentType, key)
	}
	assert.Len(t, uploader.objects, 4, "binary and VEX signatures are not delivered")
	assert.Equal(t, []string{zipKey}, uploader.verified)
}

func TestSonatype_VEXKeyFromDocument(t *testing.T) {
	f := newPyFixture()
	multi := []byte(`{"metadata":{"timestamp":"2026-12-01T12:00:00+02:00"},"vulnerabilities":[` +
		`{"id":"CVE-2024-1","affects":[{"ref":"urn:cdx:` + pySBOMUUID + `/1#x"}]},{"id":"CVE-2024-2"}]}`)
	f.files[pyVEX] = multi
	f.index.Files[4].SHA256 = sha256Hex(multi)
	uploader := newFakeS3Uploader()

	require.NoError(t, newPythonSonatypeHandler(f.registry(t), uploader).Process(context.Background(), pyRemediation()))

	got, ok := uploader.objects["vex/2026-12-01T10:00:00Z.bom.json"]
	require.True(t, ok, "a multi-CVE VEX is named by its UTC build time; got %v", uploader.order)
	assert.Equal(t, multi, got.data)
}

func TestSonatype_PythonNormalizedSBOMName(t *testing.T) {
	// The SBOM names the project "Cryptography"; the event says
	// "cryptography". The bucket path keeps the SBOM name.
	f := newPyFixture()
	sbom := bytes.Replace(pySBOMBody, []byte(`"name":"cryptography"`), []byte(`"name":"Cryptography"`), 1)
	f.files[pySBOM] = sbom
	f.index.Files[3].SHA256 = sha256Hex(sbom)
	uploader := newFakeS3Uploader()

	require.NoError(t, newPythonSonatypeHandler(f.registry(t), uploader).Process(context.Background(), pyRemediation()))
	assert.Contains(t, uploader.objects, "packages/pypi/Cryptography/43.0.3+rhlw.1/Cryptography-43.0.3+rhlw.1.zip")
}

func TestSonatype_PythonSBOMMismatchNotUploaded(t *testing.T) {
	f := newPyFixture()
	sbom := []byte(`{"serialNumber":"urn:uuid:` + pySBOMUUID + `","metadata":{"component":{"name":"requests","version":"2.32.3","purl":"pkg:pypi/requests@2.32.3"}}}`)
	f.files[pySBOM] = sbom
	f.index.Files[3].SHA256 = sha256Hex(sbom)
	uploader := newFakeS3Uploader()

	err := newPythonSonatypeHandler(f.registry(t), uploader).Process(context.Background(), pyRemediation())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SBOM coordinates")
	assert.Empty(t, uploader.objects)
}

func TestSonatype_PythonChecksumMismatchNotUploaded(t *testing.T) {
	f := newPyFixture()
	f.files[pySdist] = []byte("tampered")
	uploader := newFakeS3Uploader()

	err := newPythonSonatypeHandler(f.registry(t), uploader).Process(context.Background(), pyRemediation())
	var checksumErr *ChecksumMismatchError
	require.True(t, errors.As(err, &checksumErr), "got %v", err)
	assert.Empty(t, uploader.objects)
}

func TestSonatype_PythonEmbargoedNotUploaded(t *testing.T) {
	reg := newPyFixture().registry(t)
	reg.osv = []OSVRecord{{CVEID: "LTWL-0001"}}
	uploader := newFakeS3Uploader()

	err := newPythonSonatypeHandler(reg, uploader).Process(context.Background(), pyRemediation())
	var embargoErr *EmbargoError
	require.True(t, errors.As(err, &embargoErr), "got %v", err)
	assert.Empty(t, uploader.objects)
}

func TestSonatype_PythonConsumeClaim(t *testing.T) {
	// A python-remediated message enabled for Sonatype is delivered and its
	// offset committed.
	reg := prometheus.NewRegistry()
	uploader := newFakeS3Uploader()
	handler := newTestBridgeHandler(newPythonSonatypeHandler(newPyFixture().registry(t), uploader), reg)

	session := &mockConsumerGroupSession{ctx: context.Background()}
	require.NoError(t, handler.ConsumeClaim(session, claimWith(pythonPayload)))

	assert.Len(t, session.marked, 1)
	assert.Contains(t, uploader.objects, pyKeyBase+".zip")
	assert.Equal(t, float64(1), counterValue(t, reg, "content_sources_bridge_messages_processed_total", sonatypePartnerName))
}

func TestSonatype_JavaUnchanged(t *testing.T) {
	// The Java bundle keeps its entry order (JAR, POM, sources, javadoc)
	// and keys when the handler also serves python-remediated.
	registry := newFakeRegistry()
	registry.classifiers = map[string][]byte{"sources": []byte("src"), "javadoc": []byte("doc")}
	uploader := newFakeS3Uploader()
	java := testJavaEntry("")
	java.Layout, java.CatalogRepo = "", ""
	handler := newSonatypeHandler(uploader, []sonatypeRoute{
		{entry: java, registry: registry},
		{entry: testPythonEntry(pyRegistryURL, true), registry: newFakeRegistry()},
	})

	require.NoError(t, handler.Process(context.Background(), springRemediation()))

	assert.Equal(t, []string{
		springKeyBase + ".zip",
		springKeyBase + ".bom.json.asc",
		vexDir + "/" + testVEXDeliveredName,
		springKeyBase + ".bom.json",
	}, uploader.order)
	assert.Equal(t, []string{
		"spring-core-5.3.18.rhlw-00003.jar",
		"spring-core-5.3.18.rhlw-00003.pom",
		"spring-core-5.3.18.rhlw-00003-sources.jar",
		"spring-core-5.3.18.rhlw-00003-javadoc.jar",
	}, zipEntryNames(t, uploader.objects[springKeyBase+".zip"].data))
}
