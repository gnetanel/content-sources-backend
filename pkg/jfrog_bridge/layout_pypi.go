package jfrog_bridge

import (
	"context"
	"fmt"
	"strings"
)

const layoutPyPI = "pypi"

// deliverPyPI uploads a package-index file set to a JFrog PyPI local
// repository. Every file and signature goes to {name}/{filename} with the
// pypi.name and pypi.version matrix parameters. Each binary gets the catalog
// properties and is verified. One reindex call follows the uploads.
func (h *jfrogHandler) deliverPyPI(ctx context.Context, route jfrogRoute, rem Remediation, fs *FileSet) error {
	partner := h.Name()
	if fs.Name == "simple" || fs.Name == "packages" {
		return fmt.Errorf("pypi layout: package name %q collides with a reserved PyPI repository path", fs.Name)
	}
	params := map[string]string{
		"pypi.name":    fs.Name,
		"pypi.version": fs.Version,
	}
	repoPath := func(filename string) string {
		return escapePathSegment(fs.Name) + "/" + escapePathSegment(filename)
	}
	upload := func(filename string, data []byte, contentType string) error {
		logPartnerPipeline(partner, rem, "uploading file to partner", pipelineLogStr("file", filename))
		if err := route.jfrog.UploadFileWithParams(ctx, repoPath(filename), params, data, contentType); err != nil {
			return fmt.Errorf("upload %s: %w", filename, err)
		}
		return nil
	}
	uploadWithSignature := func(f FetchedFile) error {
		if err := upload(f.Filename, f.Data, pypiContentType(f.Filename)); err != nil {
			return err
		}
		if f.Signature == nil {
			return nil
		}
		return upload(f.Filename+route.entry.SignatureSuffix, f.Signature, "application/pgp-signature")
	}

	// 5. Upload the package files, the SBOM, and the VEX.
	for _, f := range fs.Files {
		if err := uploadWithSignature(f); err != nil {
			return err
		}
	}
	if err := uploadWithSignature(fs.SBOM); err != nil {
		return err
	}
	if err := upload(fs.VEX.Filename, fs.VEX.Data, "application/json"); err != nil {
		return err
	}

	// 6. Set catalog properties on each binary and verify it.
	props := map[string]string{
		"catalog.name":                   catalogName(route.entry.NameForm, fs.Namespace, fs.Name),
		"catalog.version":                fs.Version,
		"catalog.compatible_with":        fs.BaseVersion,
		"catalog.vendor_remote_repo_url": fs.RegistryURL,
	}
	for _, f := range fs.FilesWithRole(roleBinary) {
		logPartnerPipeline(partner, rem, "setting catalog properties on binary", pipelineLogStr("file", f.Filename))
		if err := route.jfrog.SetProperties(ctx, repoPath(f.Filename), props); err != nil {
			return fmt.Errorf("set properties on %s: %w", f.Filename, err)
		}
		logPartnerPipeline(partner, rem, "verifying delivery", pipelineLogStr("file", f.Filename))
		if err := route.jfrog.VerifyDelivery(ctx, repoPath(f.Filename)); err != nil {
			return fmt.Errorf("verify delivery of %s: %w", f.Filename, err)
		}
	}

	// 7. Recalculate the PyPI index once so pip sees the new version.
	logPartnerPipeline(partner, rem, "reindexing partner PyPI repository")
	if err := route.jfrog.ReindexPyPI(ctx); err != nil {
		return fmt.Errorf("reindex: %w", err)
	}
	return nil
}

// catalogName returns the catalog.name property for a name form:
// "{namespace}:{name}", "{name}", or "{namespace}/{name}" for scoped npm.
func catalogName(nameForm, namespace, name string) string {
	switch {
	case nameForm == nameFormGroupArtifact:
		return namespace + ":" + name
	case nameForm == nameFormNPM && namespace != "":
		return namespace + "/" + name
	default:
		return name
	}
}

// pypiContentType returns the upload content type of a PyPI repository file.
func pypiContentType(filename string) string {
	switch {
	case strings.HasSuffix(filename, ".whl"):
		return "application/zip"
	case strings.HasSuffix(filename, ".tar.gz"):
		return "application/gzip"
	case strings.HasSuffix(filename, ".json"):
		return "application/json"
	case strings.HasSuffix(filename, ".metadata"):
		return "text/plain"
	default:
		return "application/octet-stream"
	}
}
