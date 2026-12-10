// SPDX-License-Identifier: AGPL-3.0-only

package config

type CryptoEngineConfig struct {
	ID       string               `mapstructure:"id"`
	Metadata map[string]any       `mapstructure:"metadata"`
	Type     CryptoEngineProvider `mapstructure:"type"`
	Config   map[string]any       `mapstructure:",remain"`
}

type CryptoEngineConfigAdapter[E any] struct {
	ID       string
	Metadata map[string]any
	Type     CryptoEngineProvider
	Config   E
}

func (c CryptoEngineConfigAdapter[E]) Marshal(ce CryptoEngineConfig) (*CryptoEngineConfigAdapter[E], error) {
	config, err := DecodeStruct[E](ce.Config)
	if err != nil {
		return nil, err
	}
	return &CryptoEngineConfigAdapter[E]{
		ID:       ce.ID,
		Metadata: ce.Metadata,
		Type:     ce.Type,
		Config:   config,
	}, nil
}

func (c CryptoEngineConfigAdapter[E]) Unmarshal() (*CryptoEngineConfig, error) {

	config, err := EncodeStruct(c.Config)
	if err != nil {
		return nil, err
	}

	return &CryptoEngineConfig{
		ID:       c.ID,
		Metadata: c.Metadata,
		Type:     c.Type,
		Config:   config,
	}, nil
}

type CryptoEngineProvider string

const (
	HashicorpVaultProvider       CryptoEngineProvider = "hashicorp_vault"
	AWSKMSProvider               CryptoEngineProvider = "aws_kms"
	AWSSecretsManagerProvider    CryptoEngineProvider = "aws_secrets_manager"
	AzureKeyVaultProvider        CryptoEngineProvider = "azure_keyvault"
	AzureKeyVaultSecretsProvider CryptoEngineProvider = "azure_keyvault_secrets"
	FilesystemProvider           CryptoEngineProvider = "filesystem"
	PKCS11Provider               CryptoEngineProvider = "pkcs11"
)
