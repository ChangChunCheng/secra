package matching_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ChangChunCheng/secra/internal/domain"
	"github.com/ChangChunCheng/secra/internal/matching"
)

func TestNormalizeIdentifier(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"  Cisco Systems  ", "cisco_systems"},
		{"IOS-XE", "ios_xe"},
		{"ios_xe", "ios_xe"},
		{"BIG-IP", "big_ip"},
		{"FortiOS", "fortios"},
		{"  OpenSSL  ", "openssl"},
		{"golang.org/x/crypto", "golang.org/x/crypto"},
		{"@babel/core", "@babel/core"},
		{"---foo___bar   baz---", "foo_bar_baz"},
		{"   ", ""},
	}

	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, matching.NormalizeIdentifier(tc.in))
		})
	}
}

func TestParseCPEAndMatch(t *testing.T) {
	fortiAsset, err := matching.ParseCPE("cpe:2.3:o:fortinet:fortios:7.2.6:*:*:*:*:*:*:*")
	require.NoError(t, err)
	assert.Equal(t, "o", fortiAsset.Part)
	assert.Equal(t, "fortinet", fortiAsset.Vendor)
	assert.Equal(t, "fortios", fortiAsset.Product)
	assert.Equal(t, "7.2.6", fortiAsset.Version)

	fortiWildcard, err := matching.ParseCPE("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*")
	require.NoError(t, err)
	assert.Empty(t, fortiWildcard.Version)
	assert.True(t, matching.MatchCPE(fortiAsset, fortiWildcard))

	fortiPrefix, err := matching.ParseCPE("cpe:2.3:o:fortinet:fortios")
	require.NoError(t, err)
	assert.True(t, matching.MatchCPE(fortiAsset, fortiPrefix))

	// Escaped colon in CPE 2.3 and legacy CPE 2.2.
	escaped, err := matching.ParseCPE(`cpe:2.3:a:f5:big-ip_access_policy_manager:17.1.1.3:*:*:*:*:*:*:*`)
	require.NoError(t, err)
	assert.Equal(t, "f5", escaped.Vendor)
	assert.Equal(t, "big_ip_access_policy_manager", escaped.Product)
	assert.Equal(t, "17.1.1.3", escaped.Version)

	legacy, err := matching.ParseCPE("cpe:/a:openssl:openssl:3.0.13")
	require.NoError(t, err)
	assert.Equal(t, "a", legacy.Part)
	assert.Equal(t, "openssl", legacy.Vendor)
	assert.Equal(t, "openssl", legacy.Product)
	assert.Equal(t, "3.0.13", legacy.Version)

	// Mismatched part or product must NOT match.
	otherPart, err := matching.ParseCPE("cpe:2.3:a:fortinet:fortios:*:*:*:*:*:*:*:*")
	require.NoError(t, err)
	assert.False(t, matching.MatchCPE(fortiAsset, otherPart))

	otherProd, err := matching.ParseCPE("cpe:2.3:o:fortinet:fortiproxy:*:*:*:*:*:*:*:*")
	require.NoError(t, err)
	assert.False(t, matching.MatchCPE(fortiAsset, otherProd))

	// Invalid CPEs.
	_, err = matching.ParseCPE("not-a-cpe")
	assert.ErrorIs(t, err, domain.ErrInvalidInput)
	_, err = matching.ParseCPE("cpe:2.3:x:vendor:product")
	assert.ErrorIs(t, err, domain.ErrInvalidInput)
}

func TestParsePURLAndMatch(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		wantType  string
		wantNS    string
		wantName  string
		wantVer   string
		wantError bool
	}{
		{
			name:     "golang multi-segment namespace",
			raw:      "pkg:golang/golang.org/x/crypto@0.20.0",
			wantType: "golang",
			wantNS:   "golang.org/x",
			wantName: "crypto",
			wantVer:  "0.20.0",
		},
		{
			name:     "npm scoped percent-encoded",
			raw:      "pkg:npm/%40babel/core@7.24.0",
			wantType: "npm",
			wantNS:   "@babel",
			wantName: "core",
			wantVer:  "7.24.0",
		},
		{
			name:     "pypi no namespace with underscores",
			raw:      "pkg:pypi/Django_REST_Framework@3.14.0",
			wantType: "pypi",
			wantNS:   "",
			wantName: "django-rest-framework",
			wantVer:  "3.14.0",
		},
		{
			name:     "maven group and artifact",
			raw:      "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
			wantType: "maven",
			wantNS:   "org.apache.logging.log4j",
			wantName: "log4j-core",
			wantVer:  "2.14.1",
		},
		{
			name:     "deb with qualifiers",
			raw:      "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64",
			wantType: "deb",
			wantNS:   "debian",
			wantName: "openssl",
			wantVer:  "3.0.11-1~deb12u2",
		},
		{
			name:     "rpm with qualifiers and subpath",
			raw:      "pkg:rpm/redhat/openssl@3.0.7-27.el9?arch=x86_64#usr/bin",
			wantType: "rpm",
			wantNS:   "redhat",
			wantName: "openssl",
			wantVer:  "3.0.7-27.el9",
		},
		{
			name:      "missing pkg prefix",
			raw:       "golang/golang.org/x/crypto@0.20.0",
			wantError: true,
		},
		{
			name:      "missing name",
			raw:       "pkg:npm/",
			wantError: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := matching.ParsePURL(tc.raw)
			if tc.wantError {
				assert.ErrorIs(t, err, domain.ErrInvalidInput)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantType, p.Type)
			assert.Equal(t, tc.wantNS, p.Namespace)
			assert.Equal(t, tc.wantName, p.Name)
			assert.Equal(t, tc.wantVer, p.Version)
		})
	}

	// Matching assertions.
	goAsset, _ := matching.ParsePURL("pkg:golang/golang.org/x/crypto@0.20.0")
	goPkg, _ := matching.ParsePURL("pkg:golang/golang.org/x/crypto")
	goOther, _ := matching.ParsePURL("pkg:golang/github.com/other/crypto")
	assert.True(t, matching.MatchPURL(goAsset, goPkg))
	assert.False(t, matching.MatchPURL(goAsset, goOther))

	// OS distro namespace omitted on advisory side still matches deb/rpm.
	debAsset, _ := matching.ParsePURL("pkg:deb/debian/openssl@3.0.11-1~deb12u2")
	debPkg, _ := matching.ParsePURL("pkg:deb/openssl")
	assert.True(t, matching.MatchPURL(debAsset, debPkg))

	// PyPI PEP 503 underscore/hyphen equivalence.
	pyA, _ := matching.ParsePURL("pkg:pypi/my_pkg@1.0.0")
	pyB, _ := matching.ParsePURL("pkg:pypi/my-pkg")
	assert.True(t, matching.MatchPURL(pyA, pyB))
}

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		name   string
		a, b   string
		scheme domain.VersionScheme
		want   int
	}{
		// SemVer
		{"semver equal", "1.2.3", "v1.2.3", domain.VersionSchemeSemver, 0},
		{"semver build metadata ignored", "1.2.3+build.1", "1.2.3+build.99", domain.VersionSchemeSemver, 0},
		{"semver numeric minor", "1.2.0", "1.10.0", domain.VersionSchemeSemver, -1},
		{"semver prerelease < release", "1.2.3-rc.1", "1.2.3", domain.VersionSchemeSemver, -1},
		{"semver alpha < alpha.1", "1.2.3-alpha", "1.2.3-alpha.1", domain.VersionSchemeSemver, -1},
		{"semver beta.2 < beta.11", "1.2.3-beta.2", "1.2.3-beta.11", domain.VersionSchemeSemver, -1},
		{"semver numeric pre < alpha pre", "1.2.3-1", "1.2.3-alpha", domain.VersionSchemeSemver, -1},
		{"semver v prefix prerelease", "v1.2.3-alpha.1", "v1.2.3-beta.1", domain.VersionSchemeSemver, -1},

		// Vendor dotted numeric / alphanumeric
		{"fortios patch", "7.2.6", "7.2.7", domain.VersionSchemeVendor, -1},
		{"fortios equal", "7.2.6", "7.2.6", domain.VersionSchemeVendor, 0},
		{"cisco ios xe base < a", "17.9.4", "17.9.4a", domain.VersionSchemeVendor, -1},
		{"cisco ios xe a < b", "17.9.4a", "17.9.4b", domain.VersionSchemeVendor, -1},
		{"cisco ios xe b < next patch", "17.9.4b", "17.9.5", domain.VersionSchemeVendor, -1},
		{"cisco ios train", "15.2(4)M7", "15.2(4)M8", domain.VersionSchemeVendor, -1},
		{"f5 big-ip 4-part", "17.1.1.3", "17.1.1.4", domain.VersionSchemeVendor, -1},
		{"f5 big-ip 3-part < 4-part", "17.1.1", "17.1.1.3", domain.VersionSchemeVendor, -1},
		{"f5 big-ip trailing zero equal", "17.1.1", "17.1.1.0", domain.VersionSchemeVendor, 0},
		{"openssl 3.0.13 < 3.0.14", "3.0.13", "3.0.14", domain.VersionSchemeVendor, -1},
		{"openssl 1.1.1w < 1.1.1x", "1.1.1w", "1.1.1x", domain.VersionSchemeVendor, -1},
		{"openssl 1.1.1w < 1.1.2", "1.1.1w", "1.1.2", domain.VersionSchemeVendor, -1},
		{"debian tilde prerelease", "3.0.11-1~deb12u2", "3.0.11-1", domain.VersionSchemeVendor, -1},
		{"debian tilde u1 < u2", "3.0.11-1~deb12u1", "3.0.11-1~deb12u2", domain.VersionSchemeVendor, -1},
		{"rpm revision", "3.0.7-27.el9", "3.0.7-28.el9", domain.VersionSchemeVendor, -1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := matching.CompareVersions(tc.a, tc.b, tc.scheme)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)

			// Verify antisymmetry.
			rev, err := matching.CompareVersions(tc.b, tc.a, tc.scheme)
			require.NoError(t, err)
			assert.Equal(t, -tc.want, rev)
		})
	}
}

func TestIsVersionInRange(t *testing.T) {
	tests := []struct {
		name         string
		assetVersion string
		pkg          domain.AffectedPackage
		wantAffected bool
		wantDecisive bool
	}{
		{
			name:         "semver inside [1.0.0, 1.5.2)",
			assetVersion: "1.4.9",
			pkg: domain.AffectedPackage{
				VersionScheme:         domain.VersionSchemeSemver,
				VersionStart:          "1.0.0",
				VersionStartInclusive: true,
				VersionEnd:            "1.5.2",
				VersionEndInclusive:   false,
			},
			wantAffected: true,
			wantDecisive: true,
		},
		{
			name:         "semver exact start inclusive",
			assetVersion: "1.0.0",
			pkg: domain.AffectedPackage{
				VersionScheme:         domain.VersionSchemeSemver,
				VersionStart:          "1.0.0",
				VersionStartInclusive: true,
				VersionEnd:            "1.5.2",
				VersionEndInclusive:   false,
			},
			wantAffected: true,
			wantDecisive: true,
		},
		{
			name:         "semver exact start exclusive -> not affected",
			assetVersion: "1.0.0",
			pkg: domain.AffectedPackage{
				VersionScheme:         domain.VersionSchemeSemver,
				VersionStart:          "1.0.0",
				VersionStartInclusive: false,
				VersionEnd:            "1.5.2",
				VersionEndInclusive:   false,
			},
			wantAffected: false,
			wantDecisive: true,
		},
		{
			name:         "semver patched at exclusive upper bound -> zero false positive",
			assetVersion: "1.5.2",
			pkg: domain.AffectedPackage{
				VersionScheme:         domain.VersionSchemeSemver,
				VersionStart:          "1.0.0",
				VersionStartInclusive: true,
				VersionEnd:            "1.5.2",
				VersionEndInclusive:   false,
			},
			wantAffected: false,
			wantDecisive: true,
		},
		{
			name:         "semver at inclusive upper bound -> affected",
			assetVersion: "1.5.2",
			pkg: domain.AffectedPackage{
				VersionScheme:         domain.VersionSchemeSemver,
				VersionStart:          "1.0.0",
				VersionStartInclusive: true,
				VersionEnd:            "1.5.2",
				VersionEndInclusive:   true,
			},
			wantAffected: true,
			wantDecisive: true,
		},
		{
			name:         "semver prerelease below release fixed_version -> affected",
			assetVersion: "1.5.2-rc.1",
			pkg: domain.AffectedPackage{
				VersionScheme: domain.VersionSchemeSemver,
				FixedVersion:  "1.5.2",
			},
			wantAffected: true,
			wantDecisive: true,
		},
		{
			name:         "fortios 7.2.6 < fixed 7.2.7 -> confirmed_affected",
			assetVersion: "7.2.6",
			pkg: domain.AffectedPackage{
				VersionScheme:         domain.VersionSchemeVendor,
				VersionStart:          "7.2.0",
				VersionStartInclusive: true,
				FixedVersion:          "7.2.7",
			},
			wantAffected: true,
			wantDecisive: true,
		},
		{
			name:         "fortios 7.2.7 >= fixed 7.2.7 -> zero false positive",
			assetVersion: "7.2.7",
			pkg: domain.AffectedPackage{
				VersionScheme:         domain.VersionSchemeVendor,
				VersionStart:          "7.2.0",
				VersionStartInclusive: true,
				FixedVersion:          "7.2.7",
			},
			wantAffected: false,
			wantDecisive: true,
		},
		{
			name:         "cisco ios xe 17.9.4a in [17.9.1, 17.9.4b)",
			assetVersion: "17.9.4a",
			pkg: domain.AffectedPackage{
				VersionScheme:         domain.VersionSchemeVendor,
				VersionStart:          "17.9.1",
				VersionStartInclusive: true,
				FixedVersion:          "17.9.4b",
			},
			wantAffected: true,
			wantDecisive: true,
		},
		{
			name:         "cisco ios xe 17.9.4b patched -> not affected",
			assetVersion: "17.9.4b",
			pkg: domain.AffectedPackage{
				VersionScheme:         domain.VersionSchemeVendor,
				VersionStart:          "17.9.1",
				VersionStartInclusive: true,
				FixedVersion:          "17.9.4b",
			},
			wantAffected: false,
			wantDecisive: true,
		},
		{
			name:         "big-ip 17.1.1.3 affected <= 17.1.1.3",
			assetVersion: "17.1.1.3",
			pkg: domain.AffectedPackage{
				VersionScheme:         domain.VersionSchemeVendor,
				VersionStart:          "17.1.0",
				VersionStartInclusive: true,
				VersionEnd:            "17.1.1.3",
				VersionEndInclusive:   true,
			},
			wantAffected: true,
			wantDecisive: true,
		},
		{
			name:         "exact version match",
			assetVersion: "3.0.13",
			pkg: domain.AffectedPackage{
				VersionScheme: domain.VersionSchemeExact,
				VersionStart:  "3.0.13",
			},
			wantAffected: true,
			wantDecisive: true,
		},
		{
			name:         "exact version mismatch",
			assetVersion: "3.0.14",
			pkg: domain.AffectedPackage{
				VersionScheme: domain.VersionSchemeExact,
				VersionStart:  "3.0.13",
			},
			wantAffected: false,
			wantDecisive: true,
		},
		{
			name:         "pinned CPE version when range fields empty",
			assetVersion: "7.2.6",
			pkg: domain.AffectedPackage{
				CPE: "cpe:2.3:o:fortinet:fortios:7.2.6:*:*:*:*:*:*:*",
			},
			wantAffected: true,
			wantDecisive: true,
		},
		{
			name:         "pinned CPE version mismatch -> not affected",
			assetVersion: "7.2.7",
			pkg: domain.AffectedPackage{
				CPE: "cpe:2.3:o:fortinet:fortios:7.2.6:*:*:*:*:*:*:*",
			},
			wantAffected: false,
			wantDecisive: true,
		},
		{
			name:         "asset lacks version -> potential (indecisive)",
			assetVersion: "",
			pkg: domain.AffectedPackage{
				VersionScheme: domain.VersionSchemeVendor,
				FixedVersion:  "7.2.7",
			},
			wantAffected: true,
			wantDecisive: false,
		},
		{
			name:         "advisory lacks range bounds -> potential (indecisive)",
			assetVersion: "7.2.6",
			pkg: domain.AffectedPackage{
				VendorNorm:  "fortinet",
				ProductNorm: "fortios",
			},
			wantAffected: true,
			wantDecisive: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			affected, decisive := matching.IsVersionInRange(tc.assetVersion, tc.pkg)
			assert.Equal(t, tc.wantAffected, affected, "affected mismatch")
			assert.Equal(t, tc.wantDecisive, decisive, "decisive mismatch")
		})
	}
}

func TestParseAssets_CycloneDX_CSV_JSON(t *testing.T) {
	t.Run("CycloneDX 1.5 JSON SBOM", func(t *testing.T) {
		sbom := `{
			"bomFormat": "CycloneDX",
			"specVersion": "1.5",
			"components": [
				{
					"type": "library",
					"bom-ref": "go-crypto",
					"group": "golang.org/x",
					"name": "crypto",
					"version": "0.20.0",
					"purl": "pkg:golang/golang.org/x/crypto@0.20.0"
				},
				{
					"type": "operating-system",
					"bom-ref": "fw-1",
					"publisher": "Fortinet",
					"name": "FortiOS",
					"version": "7.2.6",
					"cpe": "cpe:2.3:o:fortinet:fortios:7.2.6:*:*:*:*:*:*:*",
					"components": [
						{
							"type": "library",
							"name": "openssl",
							"version": "3.0.13",
							"publisher": "OpenSSL"
						}
					]
				},
				{
					"type": "library",
					"bom-ref": "empty-comp"
				}
			]
		}`

		assets, warnings, err := matching.ParseAssets("cyclonedx_json", []byte(sbom))
		require.NoError(t, err)
		require.Len(t, assets, 3)
		require.Len(t, warnings, 1)

		assert.Equal(t, "crypto", assets[0].Name)
		assert.Equal(t, "library", assets[0].AssetType)
		assert.Equal(t, "golang.org/x", assets[0].VendorNorm)
		assert.Equal(t, "crypto", assets[0].ProductNorm)
		assert.Equal(t, "0.20.0", assets[0].Version)
		assert.Equal(t, "pkg:golang/golang.org/x/crypto@0.20.0", assets[0].PURL)

		assert.Equal(t, "FortiOS", assets[1].Name)
		assert.Equal(t, "os", assets[1].AssetType)
		assert.Equal(t, "fortinet", assets[1].VendorNorm)
		assert.Equal(t, "fortios", assets[1].ProductNorm)
		assert.Equal(t, "7.2.6", assets[1].Version)

		assert.Equal(t, "openssl", assets[2].Name)
		assert.Equal(t, "3.0.13", assets[2].Version)
	})

	t.Run("CSV with BOM, header aliases, blank lines, and bad row warning", func(t *testing.T) {
		csvData := "\xEF\xBB\xBFname,type,vendor,product,version,cpe,purl,keywords\n" +
			"Edge Firewall,firmware,Fortinet,FortiOS,7.2.6,cpe:2.3:o:fortinet:fortios:7.2.6:*:*:*:*:*:*:*,,fortigate;ssl-vpn\n" +
			"\n" +
			"Core Crypto,library,,,, ,pkg:golang/golang.org/x/crypto@0.20.0,golang\n" +
			",,,,,,,\n" +
			"Bad CPE Asset,software,Cisco,IOS-XE,17.9.4a,not-a-valid-cpe,,ios-xe\n"

		assets, warnings, err := matching.ParseAssets("csv", []byte(csvData))
		require.NoError(t, err)
		require.Len(t, assets, 3)
		require.Len(t, warnings, 1) // invalid CPE warning on row 6 (asset still imported via vendor/product)

		assert.Equal(t, "Edge Firewall", assets[0].Name)
		assert.Equal(t, "firmware", assets[0].AssetType)
		assert.Equal(t, "fortinet", assets[0].VendorNorm)
		assert.Equal(t, "fortios", assets[0].ProductNorm)
		assert.Equal(t, []string{"fortigate", "ssl-vpn"}, assets[0].Keywords)

		// Derived from PURL.
		assert.Equal(t, "golang.org/x", assets[1].VendorNorm)
		assert.Equal(t, "crypto", assets[1].ProductNorm)
		assert.Equal(t, "0.20.0", assets[1].Version)

		// Invalid CPE stripped, vendor/product preserved.
		assert.Equal(t, "cisco", assets[2].VendorNorm)
		assert.Equal(t, "ios_xe", assets[2].ProductNorm)
		assert.Empty(t, assets[2].CPE)
	})

	t.Run("JSON array and wrapped object", func(t *testing.T) {
		arr := `[
			{"name":"BIG-IP LTM","asset_type":"appliance","vendor":"F5","product":"BIG-IP","version":"17.1.1.3"},
			{}
		]`
		assets, warnings, err := matching.ParseAssets("json", []byte(arr))
		require.NoError(t, err)
		require.Len(t, assets, 1)
		require.Len(t, warnings, 1)
		assert.Equal(t, "hardware", assets[0].AssetType)
		assert.Equal(t, "f5", assets[0].VendorNorm)
		assert.Equal(t, "big_ip", assets[0].ProductNorm)

		wrapped := `{"assets":[{"name":"Nginx Ingress","vendor_norm":"nginx","product_norm":"nginx","version":"1.25.3"}]}`
		assets2, warnings2, err := matching.ParseAssets("json", []byte(wrapped))
		require.NoError(t, err)
		assert.Empty(t, warnings2)
		require.Len(t, assets2, 1)
		assert.Equal(t, "nginx", assets2[0].ProductNorm)
	})

	t.Run("Invalid format or empty payload", func(t *testing.T) {
		_, _, err := matching.ParseAssets("xml", []byte("<bom/>"))
		assert.ErrorIs(t, err, domain.ErrInvalidInput)

		_, _, err = matching.ParseAssets("json", []byte("   "))
		assert.ErrorIs(t, err, domain.ErrInvalidInput)
	})
}

// --- In-memory mock repositories for pure unit testing of Engine ---

type mockAssetRepo struct {
	domain.AssetRepository
	assets []*domain.Asset
}

func (m *mockAssetRepo) GetByID(_ context.Context, teamID, id uuid.UUID) (*domain.Asset, error) {
	for _, a := range m.assets {
		if a.TeamID == teamID && a.ID == id {
			return a, nil
		}
	}
	return nil, domain.ErrNotFound
}
func (m *mockAssetRepo) ListAll(_ context.Context) ([]*domain.Asset, error) { return m.assets, nil }
func (m *mockAssetRepo) ListAllByTeam(_ context.Context, teamID uuid.UUID) ([]*domain.Asset, error) {
	var out []*domain.Asset
	for _, a := range m.assets {
		if a.TeamID == teamID {
			out = append(out, a)
		}
	}
	return out, nil
}

type mockAdvisoryRepo struct {
	domain.AdvisoryRepository
	advisories []*domain.Advisory
	packages   map[uuid.UUID][]*domain.AffectedPackage
}

func (m *mockAdvisoryRepo) GetByID(_ context.Context, id uuid.UUID) (*domain.Advisory, error) {
	for _, a := range m.advisories {
		if a.ID == id {
			return a, nil
		}
	}
	return nil, domain.ErrNotFound
}
func (m *mockAdvisoryRepo) List(_ context.Context, filter domain.AdvisoryFilter) ([]*domain.Advisory, int64, error) {
	var out []*domain.Advisory
	for _, a := range m.advisories {
		if filter.ReviewStatus != "" && a.ReviewStatus != filter.ReviewStatus {
			continue
		}
		out = append(out, a)
	}
	return out, int64(len(out)), nil
}
func (m *mockAdvisoryRepo) ListByVulnerabilityID(_ context.Context, vulnID uuid.UUID) ([]*domain.Advisory, error) {
	var out []*domain.Advisory
	for _, a := range m.advisories {
		for _, pkg := range m.packages[a.ID] {
			if pkg.VulnerabilityID != nil && *pkg.VulnerabilityID == vulnID {
				out = append(out, a)
				break
			}
		}
	}
	return out, nil
}
func (m *mockAdvisoryRepo) ListAffectedPackagesByAdvisoryID(_ context.Context, advID uuid.UUID) ([]*domain.AffectedPackage, error) {
	return m.packages[advID], nil
}

type mockVulnRepo struct {
	domain.VulnerabilityRepository
	vulns []*domain.Vulnerability
}

func (m *mockVulnRepo) GetByID(_ context.Context, id uuid.UUID) (*domain.Vulnerability, error) {
	for _, v := range m.vulns {
		if v.ID == id {
			return v, nil
		}
	}
	return nil, domain.ErrNotFound
}
func (m *mockVulnRepo) GetByCVEID(_ context.Context, cveID string) (*domain.Vulnerability, error) {
	for _, v := range m.vulns {
		if v.CVEID == cveID {
			return v, nil
		}
	}
	return nil, domain.ErrNotFound
}

type mockExposureRepo struct {
	domain.ExposureRepository
	records map[string]*domain.Exposure
}

func newMockExposureRepo() *mockExposureRepo {
	return &mockExposureRepo{records: make(map[string]*domain.Exposure)}
}

func expKey(e *domain.Exposure) string {
	if e.VulnerabilityID != nil {
		return e.AssetID.String() + "|v|" + e.VulnerabilityID.String()
	}
	return e.AssetID.String() + "|a|" + e.AdvisoryID.String()
}

func (m *mockExposureRepo) Upsert(_ context.Context, e *domain.Exposure) error {
	cp := *e
	if cp.ID == uuid.Nil {
		cp.ID = uuid.New()
	}
	m.records[expKey(&cp)] = &cp
	return nil
}

func (m *mockExposureRepo) DeleteByAsset(_ context.Context, assetID uuid.UUID) error {
	for k, v := range m.records {
		if v.AssetID == assetID {
			delete(m.records, k)
		}
	}
	return nil
}

func (m *mockExposureRepo) DeleteStaleForAsset(_ context.Context, assetID uuid.UUID, evaluatedBefore time.Time) error {
	for k, v := range m.records {
		if v.AssetID == assetID && v.LastEvaluatedAt.Before(evaluatedBefore) {
			delete(m.records, k)
		}
	}
	return nil
}

func TestEngineMatchingRulesAndZeroFalsePositives(t *testing.T) {
	ctx := context.Background()
	teamID := uuid.New()

	fortiVuln := &domain.Vulnerability{
		ID:                uuid.New(),
		CVEID:             "CVE-2026-1001",
		Title:             "FortiOS SSL-VPN Heap Overflow",
		CanonicalSeverity: domain.SeverityCritical,
		IsKEV:             true,
	}
	goVuln := &domain.Vulnerability{
		ID:                uuid.New(),
		CVEID:             "CVE-2026-1002",
		Title:             "Go x/crypto SSH Auth Bypass",
		CanonicalSeverity: domain.SeverityHigh,
	}
	noRangeVuln := &domain.Vulnerability{
		ID:                uuid.New(),
		CVEID:             "CVE-2026-1003",
		Title:             "Redis Unspecified Range Advisory",
		CanonicalSeverity: domain.SeverityMedium,
	}

	fortiAdvID := uuid.New()
	goAdvID := uuid.New()
	noRangeAdvID := uuid.New()
	preCVEAdvID := uuid.New()
	pendingAdvID := uuid.New()

	advRepo := &mockAdvisoryRepo{
		advisories: []*domain.Advisory{
			{
				ID:           fortiAdvID,
				ExternalID:   "FG-IR-26-001",
				Title:        "FortiOS SSL-VPN RCE",
				Severity:     domain.SeverityCritical,
				ReviewStatus: domain.ReviewStatusPublished,
				CVEIDs:       []string{fortiVuln.CVEID},
			},
			{
				ID:           goAdvID,
				ExternalID:   "GO-2026-0002",
				Title:        "Go x/crypto SSH vulnerability",
				Severity:     domain.SeverityHigh,
				ReviewStatus: domain.ReviewStatusPublished,
				CVEIDs:       []string{goVuln.CVEID},
			},
			{
				ID:           noRangeAdvID,
				ExternalID:   "CERT-2026-003",
				Title:        "Redis Security Notice",
				Severity:     domain.SeverityMedium,
				ReviewStatus: domain.ReviewStatusPublished,
				CVEIDs:       []string{noRangeVuln.CVEID},
			},
			{
				ID:           preCVEAdvID,
				ExternalID:   "TWCERT-PRE-2026-99",
				Title:        "Zero-day affecting PulseGate VPN Gateway",
				Summary:      "Active exploitation observed in Taiwan targeting PulseGate appliances.",
				Severity:     domain.SeverityCritical,
				ReviewStatus: domain.ReviewStatusPublished,
			},
			{
				ID:           pendingAdvID,
				ExternalID:   "PENDING-001",
				Title:        "Unverified FortiOS rumor",
				Severity:     domain.SeverityCritical,
				ReviewStatus: domain.ReviewStatusPendingReview,
			},
		},
		packages: map[uuid.UUID][]*domain.AffectedPackage{
			fortiAdvID: {
				// Multi-branch affected ranges: 7.0.0..7.0.13 and 7.2.0..7.2.6 (fixed 7.2.7).
				{
					AdvisoryID:            fortiAdvID,
					VulnerabilityID:       &fortiVuln.ID,
					VendorNorm:            "fortinet",
					ProductNorm:           "fortios",
					CPE:                   "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
					VersionScheme:         domain.VersionSchemeVendor,
					VersionStart:          "7.0.0",
					VersionStartInclusive: true,
					FixedVersion:          "7.0.14",
				},
				{
					AdvisoryID:            fortiAdvID,
					VulnerabilityID:       &fortiVuln.ID,
					VendorNorm:            "fortinet",
					ProductNorm:           "fortios",
					CPE:                   "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
					VersionScheme:         domain.VersionSchemeVendor,
					VersionStart:          "7.2.0",
					VersionStartInclusive: true,
					FixedVersion:          "7.2.7",
				},
			},
			goAdvID: {
				{
					AdvisoryID:      goAdvID,
					VulnerabilityID: &goVuln.ID,
					PURL:            "pkg:golang/golang.org/x/crypto",
					VersionScheme:   domain.VersionSchemeSemver,
					FixedVersion:    "0.21.0",
				},
			},
			noRangeAdvID: {
				{
					AdvisoryID:      noRangeAdvID,
					VulnerabilityID: &noRangeVuln.ID,
					ProductNorm:     "redis", // vendor empty on advisory side
				},
			},
		},
	}

	vulnRepo := &mockVulnRepo{vulns: []*domain.Vulnerability{fortiVuln, goVuln, noRangeVuln}}
	assetRepo := &mockAssetRepo{}
	expRepo := newMockExposureRepo()

	var callbackCount int
	engine := matching.NewEngine(matching.EngineDeps{
		Assets:          assetRepo,
		Advisories:      advRepo,
		Vulnerabilities: vulnRepo,
		Exposures:       expRepo,
		OnExposuresDetected: func(_ context.Context, exposures []*domain.Exposure) error {
			callbackCount += len(exposures)
			return nil
		},
	})

	// 1. CPE 2.3 match inside 7.2.x range -> confirmed_affected (KEV).
	cands, err := engine.EvaluateAdHoc(ctx, matching.AdHocAssetQuery{
		CPE:           "cpe:2.3:o:fortinet:fortios:7.2.6:*:*:*:*:*:*:*",
		IncludePreCVE: true,
	})
	require.NoError(t, err)
	require.Len(t, cands, 1)
	assert.Equal(t, "CVE-2026-1001", cands[0].CVEID)
	assert.Equal(t, domain.MatchConfidenceConfirmedAffected, cands[0].MatchConfidence)
	assert.True(t, cands[0].IsKEV)

	// 2. Patched FortiOS 7.2.7 (even with keyword "fortios"!) -> ZERO false positives!
	cands, err = engine.EvaluateAdHoc(ctx, matching.AdHocAssetQuery{
		CPE:           "cpe:2.3:o:fortinet:fortios:7.2.7:*:*:*:*:*:*:*",
		Keywords:      []string{"fortios"},
		IncludePreCVE: true,
	})
	require.NoError(t, err)
	assert.Empty(t, cands, "patched asset must produce zero false positives")

	// 3. FortiOS without version -> potential.
	cands, err = engine.EvaluateAdHoc(ctx, matching.AdHocAssetQuery{
		Vendor:  "Fortinet",
		Product: "FortiOS",
	})
	require.NoError(t, err)
	require.Len(t, cands, 1)
	assert.Equal(t, domain.MatchConfidencePotential, cands[0].MatchConfidence)

	// 4. PURL match (pkg:golang/golang.org/x/crypto@0.20.0) -> confirmed_affected; 0.21.0 -> zero exposures.
	cands, err = engine.EvaluateAdHoc(ctx, matching.AdHocAssetQuery{
		PURL: "pkg:golang/golang.org/x/crypto@0.20.0",
	})
	require.NoError(t, err)
	require.Len(t, cands, 1)
	assert.Equal(t, "CVE-2026-1002", cands[0].CVEID)
	assert.Equal(t, domain.MatchConfidenceConfirmedAffected, cands[0].MatchConfidence)

	cands, err = engine.EvaluateAdHoc(ctx, matching.AdHocAssetQuery{
		PURL: "pkg:golang/golang.org/x/crypto@0.21.0",
	})
	require.NoError(t, err)
	assert.Empty(t, cands)

	// 5. Product-only match (vendor empty on advisory) without range -> potential.
	cands, err = engine.EvaluateAdHoc(ctx, matching.AdHocAssetQuery{
		Vendor:  "redis_labs",
		Product: "redis",
		Version: "7.2.4",
	})
	require.NoError(t, err)
	require.Len(t, cands, 1)
	assert.Equal(t, "CVE-2026-1003", cands[0].CVEID)
	assert.Equal(t, domain.MatchConfidencePotential, cands[0].MatchConfidence)

	// 6. Keyword fallback on Pre-CVE Advisory (excluded when IncludePreCVE=false, included when true).
	cands, err = engine.EvaluateAdHoc(ctx, matching.AdHocAssetQuery{
		Keywords:      []string{"PulseGate"},
		IncludePreCVE: false,
	})
	require.NoError(t, err)
	assert.Empty(t, cands)

	cands, err = engine.EvaluateAdHoc(ctx, matching.AdHocAssetQuery{
		Keywords:      []string{"PulseGate"},
		IncludePreCVE: true,
	})
	require.NoError(t, err)
	require.Len(t, cands, 1)
	assert.Nil(t, cands[0].VulnerabilityID)
	require.NotNil(t, cands[0].AdvisoryID)
	assert.Equal(t, preCVEAdvID, *cands[0].AdvisoryID)
	assert.Equal(t, domain.MatchConfidencePotential, cands[0].MatchConfidence)

	// 7. Word boundary check: keyword "go" must NOT match "category" or unrelated words.
	assert.True(t, matching.ContainsKeyword("Go 1.22 security release", "go"))
	assert.False(t, matching.ContainsKeyword("Category: network appliance", "go"))

	// 8. EventBus triggers EvaluateAdvisory on EventAdvisoryPublished and fires OnExposuresDetected!
	vpnAsset := &domain.Asset{
		ID:       uuid.New(),
		TeamID:   teamID,
		Name:     "PulseGate Edge",
		Keywords: []string{"PulseGate"},
	}
	assetRepo.assets = []*domain.Asset{vpnAsset}

	bus := domain.NewInMemoryEventBus()
	engine.RegisterEventHandlers(bus)

	require.NoError(t, bus.Publish(ctx, domain.AdvisoryPublishedEvent{
		AdvisoryID: preCVEAdvID,
		IsPreCVE:   true,
		Timestamp:  time.Now().UTC(),
	}))
	assert.Len(t, expRepo.records, 1)
	assert.Equal(t, 1, callbackCount)

	// Unpublished pending_review advisory must NOT create exposures.
	require.NoError(t, bus.Publish(ctx, domain.AdvisoryPublishedEvent{
		AdvisoryID: pendingAdvID,
		IsPreCVE:   true,
		Timestamp:  time.Now().UTC(),
	}))
	assert.Len(t, expRepo.records, 1)
}
