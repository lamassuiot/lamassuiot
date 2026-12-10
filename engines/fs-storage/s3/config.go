// SPDX-License-Identifier: AGPL-3.0-only

package s3

import (
	sharedAWS "github.com/lamassuiot/lamassuiot/v4/shared/aws"
)

type AWSS3FilesystemConfig struct {
	sharedAWS.AWSSDKConfig `mapstructure:",squash"`
	BucketName             string         `mapstructure:"bucket_name"`
	ID                     string         `mapstructure:"id"`
	Metadata               map[string]any `mapstructure:"metadata"`
}
