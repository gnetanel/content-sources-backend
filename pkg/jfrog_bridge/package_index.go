package jfrog_bridge

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"
)

const (
	packageIndexSuffix        = "_PACKAGE_INDEX.json"
	packageIndexSchemaVersion = 1
)

var sha256HexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// packageIndex is the {name}-{version}_PACKAGE_INDEX.json a publisher writes
// in the package directory, next to the files of every version.
type packageIndex struct {
	SchemaVersion int                `json:"schema_version"`
	Name          string             `json:"name"`
	Namespace     string             `json:"namespace"`
	Version       string             `json:"version"`
	Purl          string             `json:"purl"`
	Files         []packageIndexFile `json:"files"`
}

type packageIndexFile struct {
	Role     FileRole `json:"role"`
	Filename string   `json:"filename"`
	SHA256   string   `json:"sha256"`
}

// packagePath returns the registry path of a package for a name form.
func packagePath(nameForm, namespace, name string) string {
	switch nameForm {
	case nameFormGroupArtifact:
		return groupPath(namespace) + "/" + name
	case nameFormNPM:
		if namespace != "" {
			return strings.TrimPrefix(namespace, "@") + "/" + name
		}
		return name
	default:
		return name
	}
}

// packageIndexFilename returns the index file name of one release:
// {name}-{version}_PACKAGE_INDEX.json.
func packageIndexFilename(rem Remediation) string {
	return rem.Name + "-" + rem.Version + packageIndexSuffix
}

// packageIndexURL returns the package index URL for rem, from
// index_path_template when set, otherwise
// {registry_url}/{package_path}/{name}-{version}_PACKAGE_INDEX.json.
// Every version of a package shares the package directory.
func packageIndexURL(entry ecosystemEntry, rem Remediation) string {
	registryURL := strings.TrimSuffix(entry.RegistryURL, "/")
	indexFilename := escapePathSegment(packageIndexFilename(rem))
	if entry.IndexPathTemplate == "" {
		return fmt.Sprintf("%s/%s/%s", registryURL,
			escapePath(packagePath(entry.NameForm, rem.Namespace, rem.Name)), indexFilename)
	}
	values := map[string]string{
		"registry_url":   registryURL,
		"namespace":      escapePathSegment(rem.Namespace),
		"name":           escapePath(rem.Name),
		"group_path":     escapePath(groupPath(rem.Namespace)),
		"version":        escapePathSegment(rem.Version),
		"index_filename": indexFilename,
	}
	return placeholderPattern.ReplaceAllStringFunc(entry.IndexPathTemplate, func(m string) string {
		return values[strings.Trim(m, "{}")]
	})
}

// fetchPackageIndexFileSet fetches a package version through its package
// index. The index names every file, its role, and its SHA-256. The VEX
// document comes from registry_vex_url, not from the index.
func fetchPackageIndexFileSet(ctx context.Context, partner string, registry RegistryClient, entry ecosystemEntry, rem Remediation) (*FileSet, error) {
	fs := newFileSet(entry, rem)

	// 1. Fetch the index and check it describes this release.
	indexURL := packageIndexURL(entry, rem)
	logPartnerPipeline(partner, rem, "fetching package index from registry", pipelineLogStr("url", indexURL))
	indexData, err := registry.FetchURL(ctx, indexURL)
	if err != nil {
		return nil, fmt.Errorf("fetch package index: %w", err)
	}
	var index packageIndex
	if err := json.Unmarshal(indexData, &index); err != nil {
		return nil, fmt.Errorf("parse package index %s: %w", indexURL, err)
	}
	if err := validatePackageIndex(index, entry, rem); err != nil {
		return nil, fmt.Errorf("package index %s: %w", indexURL, err)
	}

	// 2. Fetch OSV records and check they contain only public CVEs, before
	// downloading the package files.
	if err := checkOSVEmbargo(ctx, partner, registry, entry, rem); err != nil {
		return nil, err
	}

	// 3. Download each file and the signature siblings, and check SHA-256.
	dir := indexURL[:strings.LastIndex(indexURL, "/")]
	for _, f := range index.Files {
		fetched, err := fetchIndexFile(ctx, partner, registry, entry, rem, dir, f)
		if err != nil {
			return nil, err
		}
		if f.Role == roleSBOM {
			fs.SBOM = fetched
		} else {
			fs.Files = append(fs.Files, fetched)
		}
	}

	// 4. Fetch the VEX whose BOM-Link matches this SBOM from registry_vex_url.
	if err := fetchManifestVEX(ctx, partner, registry, entry, rem, fs); err != nil {
		return nil, err
	}
	return fs, nil
}

// validatePackageIndex checks the index fields against the entry and the event.
func validatePackageIndex(index packageIndex, entry ecosystemEntry, rem Remediation) error {
	if index.SchemaVersion != packageIndexSchemaVersion {
		return fmt.Errorf("schema_version %d is not %d", index.SchemaVersion, packageIndexSchemaVersion)
	}
	if !namesEqual(entry.PurlType, index.Name, rem.Name) {
		return fmt.Errorf("name %q does not match %q", index.Name, rem.Name)
	}
	if index.Namespace != rem.Namespace {
		return fmt.Errorf("namespace %q does not match %q", index.Namespace, rem.Namespace)
	}
	if index.Version != rem.Version {
		return fmt.Errorf("version %q does not match %q", index.Version, rem.Version)
	}
	purl, err := packageurl.FromString(index.Purl)
	if err != nil {
		return fmt.Errorf("purl %q: %w", index.Purl, err)
	}
	if !purlNames(purl, rem.ref(entry.PurlType)) || purl.Version != rem.Version {
		return fmt.Errorf("purl %q does not match %s %s", index.Purl, entry.PurlType, gavKey(rem))
	}

	counts := map[FileRole]int{}
	seen := map[string]bool{}
	for _, f := range index.Files {
		switch f.Role {
		case roleBinary, roleSource, roleExtra, roleSBOM:
		case roleVEX:
			return fmt.Errorf("file %q has role vex; the VEX document comes from registry_vex_url", f.Filename)
		default:
			return fmt.Errorf("file %q has unknown role %q", f.Filename, f.Role)
		}
		if f.Filename == "" || f.Filename == "." || f.Filename == ".." || strings.ContainsAny(f.Filename, `/\`) {
			return fmt.Errorf("file name %q is not a plain file name", f.Filename)
		}
		if seen[f.Filename] {
			return fmt.Errorf("file %q is listed twice", f.Filename)
		}
		seen[f.Filename] = true
		if !sha256HexPattern.MatchString(f.SHA256) {
			return fmt.Errorf("file %q has no valid sha256", f.Filename)
		}
		counts[f.Role]++
	}
	if counts[roleBinary] == 0 {
		return fmt.Errorf("no binary file")
	}
	if counts[roleSBOM] != 1 {
		return fmt.Errorf("%d sbom files, want 1", counts[roleSBOM])
	}
	return nil
}

// fetchIndexFile downloads one index file and, for binary and sbom files,
// its signature sibling. The bytes must match the index SHA-256, and
// the event checksum for the file name when the event carries one.
func fetchIndexFile(ctx context.Context, partner string, registry RegistryClient, entry ecosystemEntry, rem Remediation, dir string, f packageIndexFile) (FetchedFile, error) {
	logPartnerPipeline(partner, rem, "fetching package file from registry",
		pipelineLogStr("file", f.Filename), pipelineLogStr("role", string(f.Role)))
	data, err := registry.FetchURL(ctx, dir+"/"+escapePathSegment(f.Filename))
	if err != nil {
		return FetchedFile{}, fmt.Errorf("fetch %s: %w", f.Filename, err)
	}
	actual := sha256Hex(data)
	if actual != f.SHA256 {
		return FetchedFile{}, &ChecksumMismatchError{
			msg: fmt.Sprintf("checksum mismatch for %s: index %s, got %s", f.Filename, f.SHA256, actual),
		}
	}
	if expected, ok := rem.Checksums[f.Filename]; ok && expected != f.SHA256 {
		return FetchedFile{}, &ChecksumMismatchError{
			msg: fmt.Sprintf("checksum mismatch for %s: notification %s, index %s", f.Filename, expected, f.SHA256),
		}
	}
	fetched := FetchedFile{Role: f.Role, Filename: f.Filename, Data: data, SHA256: actual}
	if f.Role == roleBinary || f.Role == roleSBOM {
		sigName := f.Filename + entry.SignatureSuffix
		sig, err := registry.FetchURL(ctx, dir+"/"+escapePathSegment(sigName))
		if err != nil {
			return FetchedFile{}, fmt.Errorf("fetch signature %s: %w", sigName, err)
		}
		fetched.Signature = sig
	}
	return fetched, nil
}
