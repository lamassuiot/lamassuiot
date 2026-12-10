// SPDX-License-Identifier: AGPL-3.0-only

//go:build !nojs

package eventfilters

func init() {
	RegisterJavascriptFilter()
}
