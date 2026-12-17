package jfrog_bridge

import (
	"context"
	"encoding/xml"
	"fmt"
	"time"
)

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
