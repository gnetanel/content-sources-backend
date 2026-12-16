package jfrog_bridge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// FileRole is the role of a package file in a FileSet.
type FileRole string

const (
	roleBinary FileRole = "binary"
	roleSource FileRole = "source"
	roleExtra  FileRole = "extra"
	roleSBOM   FileRole = "sbom"
	roleVEX    FileRole = "vex"
)

// optionalClassifiers are classified JARs added to a Maven file set when
// requested and published.
var optionalClassifiers = []string{"sources", "javadoc"}

// FetchedFile is one downloaded and verified registry file.
type FetchedFile struct {
	Role     FileRole
	Filename string
	Data     []byte
	SHA256   string
	// Signature is {Filename}{signature_suffix}; nil when not fetched.
	Signature []byte
}

// FileSet is the result of one successful fetch for one remediation. It is
// built only after the checksum, signature, embargo, SBOM, and VEX steps pass,
// and is handed to the partner delivery.
type FileSet struct {
	EventType   string
	PurlType    string
	Namespace   string
	Name        string
	Version     string
	BaseVersion string
	// RegistryURL is the registry the files came from.
	RegistryURL string
	// Files holds the binary, source, and extra files in fetch order.
	Files      []FetchedFile
	SBOM       FetchedFile
	SBOMSerial string
	VEX        FetchedFile
	// VEXCVEID is empty for a multi-CVE VEX document.
	VEXCVEID string
	// VEXTimestamp is the VEX build time as published (ISO-8601).
	VEXTimestamp string
}

// File returns the first file in Files with the given name.
func (fs *FileSet) File(filename string) (FetchedFile, bool) {
	for _, f := range fs.Files {
		if f.Filename == filename {
			return f, true
		}
	}
	return FetchedFile{}, false
}

// FilesWithRole returns the files in Files that have one of the roles, in order.
func (fs *FileSet) FilesWithRole(roles ...FileRole) []FetchedFile {
	var out []FetchedFile
	for _, f := range fs.Files {
		for _, r := range roles {
			if f.Role == r {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

// fetchOptions selects optional files for a partner.
type fetchOptions struct {
	// classifiers adds the optional sources and javadoc JARs to a Maven file set.
	classifiers bool
}

// fetchFileSet fetches and verifies everything a partner delivers for rem,
// using the entry's discovery mode.
func fetchFileSet(ctx context.Context, partner string, registry RegistryClient, entry ecosystemEntry, rem Remediation, opts fetchOptions) (*FileSet, error) {
	switch entry.Discovery {
	case discoveryMaven:
		return fetchMavenFileSet(ctx, partner, registry, entry, rem, opts)
	case discoveryPackageIndex:
		return fetchPackageIndexFileSet(ctx, partner, registry, entry, rem)
	default:
		return nil, fmt.Errorf("unknown discovery %q for %s", entry.Discovery, entry.EventType)
	}
}

func newFileSet(entry ecosystemEntry, rem Remediation) *FileSet {
	return &FileSet{
		EventType:   entry.EventType,
		PurlType:    entry.PurlType,
		Namespace:   rem.Namespace,
		Name:        rem.Name,
		Version:     rem.Version,
		BaseVersion: rem.BaseVersion,
		RegistryURL: entry.RegistryURL,
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// fetchMavenFileSet fetches a Maven release from its fixed Maven paths. The
// JAR is the binary, the sources JAR the source, and the POM and javadoc JAR
// are extra files.
func fetchMavenFileSet(ctx context.Context, partner string, registry RegistryClient, entry ecosystemEntry, rem Remediation, opts fetchOptions) (*FileSet, error) {
	fs := newFileSet(entry, rem)

	// 1a. Fetch JAR from registry
	logPartnerPipeline(partner, rem, "fetching JAR from registry")
	jarData, jarSHA256, err := registry.FetchJAR(ctx, rem.Namespace, rem.Name, rem.Version)
	if err != nil {
		return nil, fmt.Errorf("fetch JAR: %w", err)
	}

	// 1b. Verify JAR integrity against notification checksum
	jarFilename := fmt.Sprintf("%s-%s.jar", rem.Name, rem.Version)
	if err := verifyJARChecksum(jarFilename, jarSHA256, rem.Checksums); err != nil {
		return nil, fmt.Errorf("checksum verification: %w", err)
	}
	fs.Files = append(fs.Files, FetchedFile{Role: roleBinary, Filename: jarFilename, Data: jarData, SHA256: jarSHA256})

	logPartnerPipeline(partner, rem, "fetching POM from registry")
	pomData, err := registry.FetchPOM(ctx, rem.Namespace, rem.Name, rem.Version)
	if err != nil {
		return nil, fmt.Errorf("fetch POM: %w", err)
	}
	fs.Files = append(fs.Files, FetchedFile{
		Role: roleExtra, Filename: mavenPOMFilename(rem), Data: pomData, SHA256: sha256Hex(pomData),
	})

	if opts.classifiers {
		for _, classifier := range optionalClassifiers {
			logPartnerPipeline(partner, rem, "fetching classified JAR from registry", pipelineLogStr("classifier", classifier))
			data, err := registry.FetchClassifier(ctx, rem.Namespace, rem.Name, rem.Version, classifier)
			if err != nil {
				return nil, fmt.Errorf("fetch %s JAR: %w", classifier, err)
			}
			if data == nil {
				continue
			}
			role := roleExtra
			if classifier == "sources" {
				role = roleSource
			}
			fs.Files = append(fs.Files, FetchedFile{
				Role:     role,
				Filename: fmt.Sprintf("%s-%s-%s.jar", rem.Name, rem.Version, classifier),
				Data:     data,
				SHA256:   sha256Hex(data),
			})
		}
	}

	// 2. Fetch OSV records and check they contain only public CVEs
	if err := checkOSVEmbargo(ctx, partner, registry, entry, rem); err != nil {
		return nil, err
	}

	// 3. Fetch the enriched SBOM and its RADAS signature from Pulp Maven.
	logPartnerPipeline(partner, rem, "fetching SBOM from registry")
	sbomData, sbomASC, err := registry.FetchSBOM(ctx, rem.Namespace, rem.Name, rem.Version)
	if err != nil {
		return nil, fmt.Errorf("fetch SBOM: %w", err)
	}
	fs.SBOM = FetchedFile{
		Role:      roleSBOM,
		Filename:  fmt.Sprintf("%s-%s.bom.json", rem.Name, rem.Version),
		Data:      sbomData,
		SHA256:    sha256Hex(sbomData),
		Signature: sbomASC,
	}

	// 4. Fetch the VEX whose BOM-Link matches this SBOM.
	if err := fetchManifestVEX(ctx, partner, registry, entry, rem, fs); err != nil {
		return nil, err
	}
	return fs, nil
}

func mavenPOMFilename(rem Remediation) string {
	return fmt.Sprintf("%s-%s.pom", rem.Name, rem.Version)
}

// checkOSVEmbargo fetches the OSV records for rem and runs the content embargo check.
func checkOSVEmbargo(ctx context.Context, partner string, registry RegistryClient, entry ecosystemEntry, rem Remediation) error {
	logPartnerPipeline(partner, rem, "fetching OSV records from registry", pipelineLogStr("base_version", rem.BaseVersion))
	osvRecords, err := registry.FetchOSVRecords(ctx, rem.ref(entry.PurlType), rem.BaseVersion)
	if err != nil {
		return fmt.Errorf("fetch OSV records: %w", err)
	}
	if err := ValidateOSVRecords(osvRecords); err != nil {
		return fmt.Errorf("content embargo check: %w", err)
	}
	return nil
}

// fetchManifestVEX selects the VEX document from the registry_vex_url
// PULP_MANIFEST and stores it in fs. fs.SBOM must be set.
func fetchManifestVEX(ctx context.Context, partner string, registry RegistryClient, entry ecosystemEntry, rem Remediation, fs *FileSet) error {
	serial, err := sbomSerialNumber(fs.SBOM.Data)
	if err != nil {
		return fmt.Errorf("sbom serialNumber: %w", err)
	}
	fs.SBOMSerial = serial
	logPartnerPipeline(partner, rem, "fetching VEX from registry", pipelineLogStr("sbom_serial", serial))
	vexDoc, err := registry.FetchVEX(ctx, rem.CVEsFixed, rem.ref(entry.PurlType), rem.Version, serial, sbomTimestamp(fs.SBOM.Data))
	if err != nil {
		return fmt.Errorf("fetch VEX: %w", err)
	}
	fs.VEX = FetchedFile{Role: roleVEX, Filename: vexDoc.Filename, Data: vexDoc.Data, SHA256: sha256Hex(vexDoc.Data)}
	fs.VEXCVEID = vexDoc.CVEID
	fs.VEXTimestamp = vexDoc.Timestamp
	return nil
}
