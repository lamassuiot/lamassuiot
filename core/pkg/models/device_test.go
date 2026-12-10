// SPDX-License-Identifier: AGPL-3.0-only

package models

import "testing"

func TestDeviceEventRecordTableName(t *testing.T) {
	if got, want := (DeviceEventRecord{}).TableName(), "device_events"; got != want {
		t.Fatalf("DeviceEventRecord.TableName() = %q, want %q", got, want)
	}
}
