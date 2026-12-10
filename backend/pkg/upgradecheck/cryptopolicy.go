package upgradecheck

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	bconfig "github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	mhelper "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres/migrations/helpers"
)

const cryptoPolicyCheckName = "crypto policy"

// CryptoPolicyCheck lists, on a 3.8 database, what the system crypto policy of v4 (strict by default) stops: CAs whose
// key it restricts, which can no longer be reissued, and issuance profiles with crypto enforcement on that allow a key
// spec it restricts. It is a warning: existing keys and certificates keep working.
func CryptoPolicyCheck(policy bconfig.CryptoPolicy) Check {
	return Check{
		Name:    cryptoPolicyCheckName,
		Warning: true,
		Run: func(ctx context.Context, env *Env) ([]string, error) {
			db, err := env.Schema("ca")
			if err != nil {
				return nil, err
			}
			db = db.WithContext(ctx)
			system := policy.EffectiveRestrictedAlgorithms()
			problems := []string{}

			var cas []struct {
				ID          string
				Certificate string
			}
			if err := db.Raw(`SELECT a.id, c.certificate FROM ca.ca_certificates a
				JOIN ca.certificates c ON c.serial_number = a.serial_number ORDER BY a.id`).Scan(&cas).Error; err != nil {
				return nil, fmt.Errorf("read CAs: %w", err)
			}
			for _, ca := range cas {
				cert, err := mhelper.DecodeCertificate(ca.Certificate)
				if err != nil {
					continue // reported by the checks of the migrations that read the certificate
				}
				alg, size, ok := keypolicy.PublicKeySpec(cert.PublicKey)
				if !ok {
					continue
				}
				if err := keypolicy.CheckSystem(system, alg, size); err != nil {
					reason := strings.TrimPrefix(err.Error(), "crypto policy violation: ")
					problems = append(problems, fmt.Sprintf("CA %s (CN=%s): %s: it can no longer be reissued; relax crypto_policy.restricted_algorithms or move it to a new key", ca.ID, cert.Subject.CommonName, reason))
				}
			}

			var profiles []struct {
				ID         string
				Name       string
				AllowRSA   bool           `gorm:"column:allow_rsa"`
				RSASizes   sql.NullString `gorm:"column:rsa_sizes"`
				AllowECDSA bool           `gorm:"column:allow_ecdsa"`
				ECDSASizes sql.NullString `gorm:"column:ecdsa_sizes"`
			}
			if err := db.Raw(`SELECT id, name, crypto_enforcement_allow_rsa_keys AS allow_rsa,
				crypto_enforcement_allowed_rsa_key_sizes AS rsa_sizes, crypto_enforcement_allow_ecdsa_keys AS allow_ecdsa,
				crypto_enforcement_allowed_ecdsa_key_sizes AS ecdsa_sizes
				FROM ca.issuance_profiles WHERE crypto_enforcement_enabled ORDER BY id`).Scan(&profiles).Error; err != nil {
				return nil, fmt.Errorf("read issuance profiles: %w", err)
			}
			for _, p := range profiles {
				legacy, err := mhelper.LegacyCryptoRules(p.AllowRSA, p.RSASizes, p.AllowECDSA, p.ECDSASizes)
				if err != nil {
					problems = append(problems, fmt.Sprintf("issuance profile %s (%s): %s", p.ID, p.Name, err))
					continue
				}
				rules := make([]models.AlgorithmRule, len(legacy))
				for i, r := range legacy {
					rules[i] = models.AlgorithmRule{Algorithm: r.Algorithm, Sizes: r.Sizes}
				}
				blocked := keypolicy.Blocked(system, rules)
				if len(blocked) == 0 {
					continue
				}
				allows, restricts := []string{}, []string{}
				for _, b := range blocked {
					allows = append(allows, keypolicy.DescribeAllow(b))
					for _, s := range system {
						if strings.EqualFold(s.Algorithm, b.Algorithm) {
							restricts = append(restricts, keypolicy.DescribeDeny(s))
						}
					}
				}
				problems = append(problems, fmt.Sprintf("issuance profile %s (%s) allows %s, which the system crypto policy (%s) partly restricts: certificates for those keys will be refused; relax crypto_policy.restricted_algorithms or tighten the profile",
					p.ID, p.Name, strings.Join(allows, "; "), strings.Join(restricts, ", ")))
			}
			return problems, nil
		},
	}
}
