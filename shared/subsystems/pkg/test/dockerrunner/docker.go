// SPDX-License-Identifier: AGPL-3.0-only

package dockerrunner

import (
	"context"
	"fmt"

	mobycontainer "github.com/moby/moby/api/types/container"
	"github.com/ory/dockertest/v4"
)

func RunDocker(repository string, opts ...dockertest.RunOption) (func() error, dockertest.ClosableResource, dockertest.ClosablePool, error) {
	ctx := context.Background()
	pool, err := dockertest.NewPool(ctx, "")
	if err != nil {
		return nil, nil, nil, fmt.Errorf("could not connect to Docker: %w", err)
	}

	opts = append([]dockertest.RunOption{
		dockertest.WithHostConfig(func(config *mobycontainer.HostConfig) {
			config.RestartPolicy = mobycontainer.RestartPolicy{Name: mobycontainer.RestartPolicyDisabled}
			config.AutoRemove = true
		}),
	}, opts...)
	resource, err := pool.Run(ctx, repository, opts...)
	if err != nil {
		pool.Close(ctx)
		return nil, nil, nil, err
	}

	fnCleanup := func() error {
		return resource.Close(ctx)
	}

	return fnCleanup, resource, pool, nil
}
