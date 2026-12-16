package jfrog_bridge

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/content-services/content-sources-backend/pkg/lightwell/rhlw"
)

// Remediation is the internal representation of a single package release
// extracted from a CloudEvents bridge message.
type Remediation struct {
	// EventType is the ecosystem entry the remediation was parsed with.
	// Empty means java-remediated.
	EventType   string
	Namespace   string
	Name        string
	Version     string
	BaseVersion string
	CVEsFixed   []string
	Checksums   map[string]string // filename → sha256hex (nil if absent)
}

// UnmarshalJSON also reads the GroupID and ArtifactID keys written before the
// Namespace/Name rename, so simulate tasks queued before a deploy still run.
func (r *Remediation) UnmarshalJSON(data []byte) error {
	type plain Remediation
	var aux struct {
		plain
		GroupID    string
		ArtifactID string
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	*r = Remediation(aux.plain)
	if r.Namespace == "" {
		r.Namespace = aux.GroupID
	}
	if r.Name == "" {
		r.Name = aux.ArtifactID
	}
	return nil
}

// packageRef identifies a package for purl, OSV, and VEX matching.
type packageRef struct {
	PurlType  string
	Namespace string
	Name      string
}

func (r Remediation) ref(purlType string) packageRef {
	return packageRef{PurlType: purlType, Namespace: r.Namespace, Name: r.Name}
}

// cloudEvent mirrors the CloudEvents v1.0 structure used on the dedicated
// bridge topic (platform.lightwell.advisory-created).
type cloudEvent struct {
	SpecVersion string `json:"specversion"`
	Type        string `json:"type"`
	Data        []struct {
		Payload json.RawMessage `json:"payload"`
	} `json:"data"`
}

type payloadFull struct {
	PackageName string `json:"package_name"`
	Releases    []struct {
		ReleaseNames []struct {
			Name string `json:"name"`
		} `json:"release_names"`
		RelatedCVE []struct {
			CVE      string `json:"cve"`
			Severity string `json:"severity"`
		} `json:"related_cve"`
		ArtifactChecksums map[string]string `json:"artifact_checksums,omitempty"`
	} `json:"releases"`
}

// ParseEventType returns the CloudEvents "eventtype" extension of a bridge
// message. It may be empty.
func ParseEventType(data []byte) (string, error) {
	var env struct {
		EventType string `json:"eventtype"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return "", err
	}
	return env.EventType, nil
}

// ParseRemediations parses a CloudEvents envelope from the dedicated bridge
// topic (platform.lightwell.advisory-created) into one Remediation per
// (package, version). package_name is split with nameForm. Payloads whose
// package_name does not match nameForm are skipped.
func ParseRemediations(data []byte, eventType, nameForm string) ([]Remediation, error) {
	var ce cloudEvent
	if err := json.Unmarshal(data, &ce); err != nil {
		return nil, err
	}
	if ce.SpecVersion == "" || len(ce.Data) == 0 {
		return nil, fmt.Errorf("not a CloudEvents message")
	}

	var result []Remediation
	for _, entry := range ce.Data {
		var p payloadFull
		if err := json.Unmarshal(entry.Payload, &p); err != nil {
			continue
		}
		namespace, name, err := splitPackageName(p.PackageName, nameForm)
		if err != nil {
			bridgeLog().Warn().Err(err).Str("event_type", eventType).Msg("skipping payload")
			continue
		}
		for _, rel := range p.Releases {
			cves := make([]string, 0, len(rel.RelatedCVE))
			for _, c := range rel.RelatedCVE {
				cves = append(cves, c.CVE)
			}
			for _, rn := range rel.ReleaseNames {
				result = append(result, Remediation{
					EventType:   eventType,
					Namespace:   namespace,
					Name:        name,
					Version:     rn.Name,
					BaseVersion: baseVersion(rn.Name),
					CVEsFixed:   cves,
					Checksums:   rel.ArtifactChecksums,
				})
			}
		}
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("no remediations in CloudEvents message")
	}
	return result, nil
}

// baseVersion drops a Lightwell rebuild suffix. SplitVersion accepts the
// '.', '-', and '+' forms (.rhlw-00001, -rhlw-00001, +rhlw.1).
func baseVersion(version string) string {
	upstream, _ := rhlw.SplitVersion(version)
	return upstream
}

// splitPackageName splits package_name into namespace and name:
//   - group_artifact: "group:name", both sides non-empty
//   - bare: no colon; the whole string is the name
//   - npm: "name" or "@scope/name"; the namespace is "@scope"
func splitPackageName(pkgName, nameForm string) (namespace, name string, err error) {
	switch nameForm {
	case nameFormGroupArtifact:
		parts := strings.SplitN(pkgName, ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return "", "", fmt.Errorf("invalid package_name %q: expected group:artifact", pkgName)
		}
		return parts[0], parts[1], nil
	case nameFormBare:
		if pkgName == "" || strings.Contains(pkgName, ":") {
			return "", "", fmt.Errorf("invalid package_name %q: expected a name without ':'", pkgName)
		}
		return "", pkgName, nil
	case nameFormNPM:
		if pkgName == "" || strings.Contains(pkgName, ":") {
			return "", "", fmt.Errorf("invalid package_name %q: expected an npm name", pkgName)
		}
		if !strings.HasPrefix(pkgName, "@") {
			if strings.Contains(pkgName, "/") {
				return "", "", fmt.Errorf("invalid package_name %q: unscoped npm name contains '/'", pkgName)
			}
			return "", pkgName, nil
		}
		scope, rest, ok := strings.Cut(pkgName, "/")
		if !ok || scope == "@" || rest == "" || strings.Contains(rest, "/") {
			return "", "", fmt.Errorf("invalid package_name %q: expected @scope/name", pkgName)
		}
		return scope, rest, nil
	default:
		return "", "", fmt.Errorf("unknown name_form %q", nameForm)
	}
}

var pep503Separators = regexp.MustCompile(`[-_.]+`)

// normalizePyPIName applies PEP 503 name normalization.
func normalizePyPIName(name string) string {
	return strings.ToLower(pep503Separators.ReplaceAllString(name, "-"))
}

// namesEqual compares package names for purlType. PyPI names are compared
// after PEP 503 normalization; every other type compares exactly.
func namesEqual(purlType, a, b string) bool {
	if strings.EqualFold(purlType, "pypi") {
		return normalizePyPIName(a) == normalizePyPIName(b)
	}
	return a == b
}
