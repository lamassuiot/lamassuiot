package devicemanager

import (
	"context"
	"errors"
	"strings"
	"testing"
	"uuid"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

func TestCreateDeviceGroup(t *testing.T) {
	ctx := context.Background()
	dmgr, _, err := StartDeviceManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create Device Manager test server: %s", err)
	}

	// Use HTTP SDK to test through HTTP layer
	client := dmgr.HttpDeviceManagerSDK

	testCases := []struct {
		name        string
		input       services.CreateDeviceGroupInput
		expectError bool
		errorCheck  func(error) bool
	}{
		{
			name: "OK/CreateRootGroup",
			input: services.CreateDeviceGroupInput{
				ID:          uuid.NewV7().String(),
				Name:        "Test Root Group",
				Description: "A test root group",
				ParentID:    nil,
				Criteria: []models.DeviceGroupFilterOption{
					{
						Field:           "tags",
						FilterOperation: int(resources.StringArrayContains),
						Value:           "production",
					},
				},
			},
			expectError: false,
		},
		{
			name: "Err/InvalidFilterField",
			input: services.CreateDeviceGroupInput{
				ID:          uuid.NewV7().String(),
				Name:        "Invalid Filter Group",
				Description: "Group with invalid filter field",
				ParentID:    nil,
				Criteria: []models.DeviceGroupFilterOption{
					{
						Field:           "invalid_field",
						FilterOperation: int(resources.StringEqual),
						Value:           "test",
					},
				},
			},
			expectError: true,
			errorCheck: func(err error) bool {
				// When testing through HTTP SDK, error messages may be more specific
				// Check if error message contains indication of invalid filter field
				return err != nil && (errors.Is(err, errs.ErrValidateBadRequest) ||
					strings.Contains(err.Error(), "invalid filter field"))
			},
		},
		{
			name: "Err/CircularReferenceToSelf",
			input: services.CreateDeviceGroupInput{
				ID:          uuid.NewV7().String(),
				Name:        "Self Reference Group",
				Description: "Group referencing itself",
				ParentID:    new(""), // Will be set to ID below
				Criteria:    []models.DeviceGroupFilterOption{},
			},
			expectError: true,
			errorCheck: func(err error) bool {
				return errors.Is(err, errs.ErrDeviceGroupCircularReference)
			},
		},
		{
			name: "Err/ParentNotFound",
			input: services.CreateDeviceGroupInput{
				ID:          uuid.NewV7().String(),
				Name:        "Orphan Group",
				Description: "Group with non-existent parent",
				ParentID:    new(uuid.NewV7().String()), // Use valid UUID for non-existent parent
				Criteria:    []models.DeviceGroupFilterOption{},
			},
			expectError: true,
			errorCheck: func(err error) bool {
				return errors.Is(err, errs.ErrDeviceGroupNotFound)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Special case: set ParentID to ID for circular reference test
			if tc.name == "Err/CircularReferenceToSelf" {
				tc.input.ParentID = &tc.input.ID
			}

			group, err := client.CreateDeviceGroup(ctx, tc.input)

			if tc.expectError {
				if err == nil {
					t.Fatalf("expected error but got none")
				}
				if tc.errorCheck != nil && !tc.errorCheck(err) {
					t.Fatalf("error check failed: got %v", err)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				if group.ID != tc.input.ID {
					t.Errorf("expected ID %s, got %s", tc.input.ID, group.ID)
				}
				if group.Name != tc.input.Name {
					t.Errorf("expected Name %s, got %s", tc.input.Name, group.Name)
				}
			}
		})
	}
}

func TestCreateDeviceGroupDuplicateIDReturnsConflict(t *testing.T) {
	ctx := context.Background()
	dmgr, _, err := StartDeviceManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create Device Manager test server: %s", err)
	}

	input := services.CreateDeviceGroupInput{
		ID:       uuid.NewV7().String(),
		Name:     "Duplicated Group",
		Criteria: []models.DeviceGroupFilterOption{},
	}
	if _, err := dmgr.HttpDeviceManagerSDK.CreateDeviceGroup(ctx, input); err != nil {
		t.Fatalf("could not create device group: %s", err)
	}

	_, err = dmgr.HttpDeviceManagerSDK.CreateDeviceGroup(ctx, input)
	if !errors.Is(err, errs.ErrDeviceGroupAlreadyExists) {
		t.Fatalf("expected %v, got %v", errs.ErrDeviceGroupAlreadyExists, err)
	}
}

func TestNestedDeviceGroups(t *testing.T) {
	ctx := context.Background()
	dmgr, _, err := StartDeviceManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create Device Manager test server: %s", err)
	}

	// Use HTTP SDK to test through HTTP layer
	client := dmgr.HttpDeviceManagerSDK

	// Create root group
	rootGroupID := uuid.NewV7().String()
	_, err = client.CreateDeviceGroup(ctx, services.CreateDeviceGroupInput{
		ID:          rootGroupID,
		Name:        "All Sensors",
		Description: "Root group for all sensors",
		ParentID:    nil,
		Criteria: []models.DeviceGroupFilterOption{
			{
				Field:           "tags",
				FilterOperation: int(resources.StringArrayContains),
				Value:           "sensor",
			},
		},
	})
	if err != nil {
		t.Fatalf("could not create root group: %s", err)
	}

	// Create child group
	childGroupID := uuid.NewV7().String()
	childGroup, err := client.CreateDeviceGroup(ctx, services.CreateDeviceGroupInput{
		ID:          childGroupID,
		Name:        "Active Sensors",
		Description: "Child group for active sensors",
		ParentID:    &rootGroupID,
		Criteria: []models.DeviceGroupFilterOption{
			{
				Field:           "status",
				FilterOperation: int(resources.EnumEqual),
				Value:           string(models.DeviceActive),
			},
		},
	})
	if err != nil {
		t.Fatalf("could not create child group: %s", err)
	}

	// Verify parent relationship
	if childGroup.ParentID == nil || *childGroup.ParentID != rootGroupID {
		t.Errorf("expected parent ID %s, got %v", rootGroupID, childGroup.ParentID)
	}

	// Create grandchild group
	grandchildGroupID := uuid.NewV7().String()
	grandchildGroup, err := client.CreateDeviceGroup(ctx, services.CreateDeviceGroupInput{
		ID:          grandchildGroupID,
		Name:        "High Temp Active Sensors",
		Description: "Grandchild group for high temp active sensors",
		ParentID:    &childGroupID,
		Criteria: []models.DeviceGroupFilterOption{
			{
				Field:           "metadata",
				FilterOperation: int(resources.JsonPathExpression),
				Value:           "$.temp > 50",
			},
		},
	})
	if err != nil {
		t.Fatalf("could not create grandchild group: %s", err)
	}

	// Test circular reference prevention
	// Try to make root group a child of grandchild (should fail)
	_, err = client.UpdateDeviceGroup(ctx, services.UpdateDeviceGroupInput{
		ID:       rootGroupID,
		ParentID: &grandchildGroupID,
	})
	if err == nil {
		t.Fatal("expected circular reference error but got none")
	}
	if !errors.Is(err, errs.ErrDeviceGroupCircularReference) {
		t.Fatalf("expected ErrDeviceGroupCircularReference, got %v", err)
	}

	// Verify grandchild has correct parent
	if grandchildGroup.ParentID == nil || *grandchildGroup.ParentID != childGroupID {
		t.Errorf("expected parent ID %s, got %v", childGroupID, grandchildGroup.ParentID)
	}
}

func TestGetDevicesByGroup(t *testing.T) {
	ctx := context.Background()
	dmgr, _, err := StartDeviceManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create Device Manager test server: %s", err)
	}

	// Use HTTP SDK to test through HTTP layer
	client := dmgr.HttpDeviceManagerSDK

	// Create test devices
	device1ID := uuid.NewV7().String()
	_, err = client.CreateDevice(ctx, services.CreateDeviceInput{
		ID:        device1ID,
		Tags:      []string{"sensor", "production"},
		DMSID:     "test-dms",
		Icon:      "sensor",
		IconColor: "#00FF00",
	})
	if err != nil {
		t.Fatalf("could not create device 1: %s", err)
	}

	device2ID := uuid.NewV7().String()
	_, err = client.CreateDevice(ctx, services.CreateDeviceInput{
		ID:        device2ID,
		Tags:      []string{"sensor", "development"},
		DMSID:     "test-dms",
		Icon:      "sensor",
		IconColor: "#0000FF",
	})
	if err != nil {
		t.Fatalf("could not create device 2: %s", err)
	}

	device3ID := uuid.NewV7().String()
	_, err = client.CreateDevice(ctx, services.CreateDeviceInput{
		ID:        device3ID,
		Tags:      []string{"actuator", "production"},
		DMSID:     "test-dms",
		Icon:      "actuator",
		IconColor: "#FF0000",
	})
	if err != nil {
		t.Fatalf("could not create device 3: %s", err)
	}

	// Create device group for sensors
	sensorGroupID := uuid.NewV7().String()
	_, err = dmgr.Service.CreateDeviceGroup(ctx, services.CreateDeviceGroupInput{
		ID:          sensorGroupID,
		Name:        "Sensor Devices",
		Description: "All sensor devices",
		ParentID:    nil,
		Criteria: []models.DeviceGroupFilterOption{
			{
				Field:           "tags",
				FilterOperation: int(resources.StringArrayContains),
				Value:           "sensor",
			},
		},
	})
	if err != nil {
		t.Fatalf("could not create sensor group: %s", err)
	}

	// Create nested group for production sensors
	prodSensorGroupID := uuid.NewV7().String()
	_, err = client.CreateDeviceGroup(ctx, services.CreateDeviceGroupInput{
		ID:          prodSensorGroupID,
		Name:        "Production Sensors",
		Description: "Production sensor devices",
		ParentID:    &sensorGroupID,
		Criteria: []models.DeviceGroupFilterOption{
			{
				Field:           "tags",
				FilterOperation: int(resources.StringArrayContains),
				Value:           "production",
			},
		},
	})
	if err != nil {
		t.Fatalf("could not create production sensor group: %s", err)
	}

	// Test getting devices from root group (should return 2 sensors)
	sensorDevices := []models.Device{}
	_, err = client.GetDevicesByGroup(ctx, services.GetDevicesByGroupInput{
		GroupID: sensorGroupID,
		ListInput: resources.ListInput[models.Device]{
			ExhaustiveRun: false,
			ApplyFunc: func(dev models.Device) {
				sensorDevices = append(sensorDevices, dev)
			},
		},
	})
	if err != nil {
		t.Fatalf("could not get devices by sensor group: %s", err)
	}
	if len(sensorDevices) != 2 {
		t.Errorf("expected 2 sensor devices, got %d", len(sensorDevices))
	}

	// Test getting devices from nested group (should return 1 production sensor)
	prodSensorDevices := []models.Device{}
	_, err = client.GetDevicesByGroup(ctx, services.GetDevicesByGroupInput{
		GroupID: prodSensorGroupID,
		ListInput: resources.ListInput[models.Device]{
			ExhaustiveRun: false,
			ApplyFunc: func(dev models.Device) {
				prodSensorDevices = append(prodSensorDevices, dev)
			},
		},
	})
	if err != nil {
		t.Fatalf("could not get devices by production sensor group: %s", err)
	}
	if len(prodSensorDevices) != 1 {
		t.Errorf("expected 1 production sensor device, got %d", len(prodSensorDevices))
	}
	if len(prodSensorDevices) > 0 && prodSensorDevices[0].ID != device1ID {
		t.Errorf("expected device1 in production sensors, got %s", prodSensorDevices[0].ID)
	}
}

func TestGetDeviceGroupStats(t *testing.T) {
	ctx := context.Background()
	dmgr, _, err := StartDeviceManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create Device Manager test server: %s", err)
	}

	// Use HTTP SDK to test through HTTP layer
	client := dmgr.HttpDeviceManagerSDK

	// Create test devices with different statuses
	device1ID := uuid.NewV7().String()
	_, err = client.CreateDevice(ctx, services.CreateDeviceInput{
		ID:        device1ID,
		Tags:      []string{"sensor"},
		DMSID:     "test-dms",
		Icon:      "sensor",
		IconColor: "#00FF00",
	})
	if err != nil {
		t.Fatalf("could not create device 1: %s", err)
	}

	device2ID := uuid.NewV7().String()
	_, err = client.CreateDevice(ctx, services.CreateDeviceInput{
		ID:        device2ID,
		Tags:      []string{"sensor"},
		DMSID:     "test-dms",
		Icon:      "sensor",
		IconColor: "#0000FF",
	})
	if err != nil {
		t.Fatalf("could not create device 2: %s", err)
	}

	device3ID := uuid.NewV7().String()
	_, err = client.CreateDevice(ctx, services.CreateDeviceInput{
		ID:        device3ID,
		Tags:      []string{"actuator"},
		DMSID:     "test-dms",
		Icon:      "actuator",
		IconColor: "#FF0000",
	})
	if err != nil {
		t.Fatalf("could not create device 3: %s", err)
	}

	// Create device group for sensors
	sensorGroupID := uuid.NewV7().String()
	_, err = client.CreateDeviceGroup(ctx, services.CreateDeviceGroupInput{
		ID:          sensorGroupID,
		Name:        "Sensor Devices",
		Description: "All sensor devices",
		ParentID:    nil,
		Criteria: []models.DeviceGroupFilterOption{
			{
				Field:           "tags",
				FilterOperation: int(resources.StringArrayContains),
				Value:           "sensor",
			},
		},
	})
	if err != nil {
		t.Fatalf("could not create sensor group: %s", err)
	}

	// Get stats for sensor group
	stats, err := client.GetDeviceGroupStats(ctx, services.GetDeviceGroupStatsInput{
		GroupID: sensorGroupID,
	})
	if err != nil {
		t.Fatalf("could not get device group stats: %s", err)
	}

	// Verify total count
	if stats.TotalDevices != 2 {
		t.Errorf("expected 2 total devices, got %d", stats.TotalDevices)
	}

	// Verify status distribution
	if stats.DevicesStatus[models.DeviceNoIdentity] != 2 {
		t.Errorf("expected 2 devices with NO_IDENTITY status, got %d", stats.DevicesStatus[models.DeviceNoIdentity])
	}

	// Test non-existent group
	_, err = client.GetDeviceGroupStats(ctx, services.GetDeviceGroupStatsInput{
		GroupID: uuid.NewV7().String(), // Use valid UUID for non-existent group
	})
	if err == nil {
		t.Fatal("expected error for non-existent group but got none")
	}
	if !errors.Is(err, errs.ErrDeviceGroupNotFound) {
		t.Fatalf("expected ErrDeviceGroupNotFound, got %v", err)
	}

	// Clean up
	//testServer.AfterSuite()
}

func TestUpdateDeviceGroup(t *testing.T) {
	ctx := context.Background()
	dmgr, _, err := StartDeviceManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create Device Manager test server: %s", err)
	}

	// Use HTTP SDK to test through HTTP layer
	client := dmgr.HttpDeviceManagerSDK

	// Create initial group
	groupID := uuid.NewV7().String()
	_, err = client.CreateDeviceGroup(ctx, services.CreateDeviceGroupInput{
		ID:          groupID,
		Name:        "Original Name",
		Description: "Original Description",
		ParentID:    nil,
		Criteria: []models.DeviceGroupFilterOption{
			{
				Field:           "tags",
				FilterOperation: int(resources.StringArrayContains),
				Value:           "original",
			},
		},
	})
	if err != nil {
		t.Fatalf("could not create group: %s", err)
	}

	// Update group
	updatedGroup, err := client.UpdateDeviceGroup(ctx, services.UpdateDeviceGroupInput{
		ID:          groupID,
		Name:        "Updated Name",
		Description: "Updated Description",
		Criteria: []models.DeviceGroupFilterOption{
			{
				Field:           "tags",
				FilterOperation: int(resources.StringArrayContains),
				Value:           "updated",
			},
		},
	})
	if err != nil {
		t.Fatalf("could not update group: %s", err)
	}

	if updatedGroup.Name != "Updated Name" {
		t.Errorf("expected name 'Updated Name', got %s", updatedGroup.Name)
	}
	if updatedGroup.Description != "Updated Description" {
		t.Errorf("expected description 'Updated Description', got %s", updatedGroup.Description)
	}
}

func TestDeleteDeviceGroup(t *testing.T) {
	ctx := context.Background()
	dmgr, _, err := StartDeviceManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create Device Manager test server: %s", err)
	}

	// Use HTTP SDK to test through HTTP layer
	client := dmgr.HttpDeviceManagerSDK

	// Create group
	groupID := uuid.NewV7().String()
	_, err = client.CreateDeviceGroup(ctx, services.CreateDeviceGroupInput{
		ID:          groupID,
		Name:        "Test Group",
		Description: "Group to be deleted",
		ParentID:    nil,
		Criteria:    []models.DeviceGroupFilterOption{},
	})
	if err != nil {
		t.Fatalf("could not create group: %s", err)
	}

	// Delete group
	err = client.DeleteDeviceGroup(ctx, services.DeleteDeviceGroupInput{
		ID: groupID,
	})
	if err != nil {
		t.Fatalf("could not delete group: %s", err)
	}

	// Verify group is deleted
	_, err = client.GetDeviceGroupByID(ctx, services.GetDeviceGroupByIDInput{
		ID: groupID,
	})
	if err == nil {
		t.Fatal("expected error when getting deleted group but got none")
	}
	if !errors.Is(err, errs.ErrDeviceGroupNotFound) {
		t.Fatalf("expected ErrDeviceGroupNotFound, got %v", err)
	}
}

func TestGetDeviceGroups(t *testing.T) {
	ctx := context.Background()
	dmgr, _, err := StartDeviceManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create Device Manager test server: %s", err)
	}

	// Use HTTP SDK to test through HTTP layer
	client := dmgr.HttpDeviceManagerSDK

	// Create multiple groups
	group1ID := uuid.NewV7().String()
	_, err = client.CreateDeviceGroup(ctx, services.CreateDeviceGroupInput{
		ID:          group1ID,
		Name:        "Group 1",
		Description: "First group",
		ParentID:    nil,
		Criteria:    []models.DeviceGroupFilterOption{},
	})
	if err != nil {
		t.Fatalf("could not create group 1: %s", err)
	}

	group2ID := uuid.NewV7().String()
	_, err = client.CreateDeviceGroup(ctx, services.CreateDeviceGroupInput{
		ID:          group2ID,
		Name:        "Group 2",
		Description: "Second group",
		ParentID:    nil,
		Criteria:    []models.DeviceGroupFilterOption{},
	})
	if err != nil {
		t.Fatalf("could not create group 2: %s", err)
	}

	// Get all groups
	groups := []models.DeviceGroup{}
	_, err = client.GetDeviceGroups(ctx, services.GetDeviceGroupsInput{
		ListInput: resources.ListInput[models.DeviceGroup]{
			ExhaustiveRun: false,
			ApplyFunc: func(group models.DeviceGroup) {
				groups = append(groups, group)
			},
		},
	})
	if err != nil {
		t.Fatalf("could not get device groups: %s", err)
	}

	if len(groups) < 2 {
		t.Errorf("expected at least 2 groups, got %d", len(groups))
	}
}

func TestGetDevicesByGroupWithJsonPathMetadata(t *testing.T) {
	ctx := context.Background()
	dmgr, _, err := StartDeviceManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create Device Manager test server: %s", err)
	}
	client := dmgr.HttpDeviceManagerSDK

	// Create devices with numeric metadata
	hotDevice, err := dmgr.Service.CreateDevice(ctx, services.CreateDeviceInput{
		ID:        "hot-sensor",
		Tags:      []string{"sensor"},
		Metadata:  map[string]any{"temp": 75, "active": true, "env": "production"},
		DMSID:     "test-dms",
		Icon:      "sensor",
		IconColor: "#FF0000",
	})
	if err != nil {
		t.Fatalf("failed to create hot-sensor: %s", err)
	}

	coldDevice, err := dmgr.Service.CreateDevice(ctx, services.CreateDeviceInput{
		ID:        "cold-sensor",
		Tags:      []string{"sensor"},
		Metadata:  map[string]any{"temp": 20, "active": false, "env": "staging"},
		DMSID:     "test-dms",
		Icon:      "sensor",
		IconColor: "#0000FF",
	})
	if err != nil {
		t.Fatalf("failed to create cold-sensor: %s", err)
	}

	warmDevice, err := dmgr.Service.CreateDevice(ctx, services.CreateDeviceInput{
		ID:        "warm-sensor",
		Tags:      []string{"sensor"},
		Metadata:  map[string]any{"temp": 55, "active": true, "env": "staging"},
		DMSID:     "test-dms",
		Icon:      "sensor",
		IconColor: "#00FF00",
	})
	if err != nil {
		t.Fatalf("failed to create warm-sensor: %s", err)
	}

	// Test 1: Group filtering by numeric threshold ($.temp > 50)
	highTempGroupID := uuid.NewV7().String()
	_, err = dmgr.Service.CreateDeviceGroup(ctx, services.CreateDeviceGroupInput{
		ID:          highTempGroupID,
		Name:        "High Temp Sensors",
		Description: "Sensors with temp > 50",
		ParentID:    nil,
		Criteria: []models.DeviceGroupFilterOption{
			{
				Field:           "metadata",
				FilterOperation: int(resources.JsonPathExpression),
				Value:           "$.temp > 50",
			},
		},
	})
	if err != nil {
		t.Fatalf("failed to create high-temp group: %s", err)
	}

	highTempDevices := []models.Device{}
	_, err = client.GetDevicesByGroup(ctx, services.GetDevicesByGroupInput{
		GroupID: highTempGroupID,
		ListInput: resources.ListInput[models.Device]{
			ExhaustiveRun: true,
			ApplyFunc: func(d models.Device) {
				highTempDevices = append(highTempDevices, d)
			},
		},
	})
	if err != nil {
		t.Fatalf("GetDevicesByGroup (temp > 50) error: %s", err)
	}
	if len(highTempDevices) != 2 {
		t.Errorf("expected 2 devices with temp > 50, got %d", len(highTempDevices))
	}
	for _, d := range highTempDevices {
		if d.ID == coldDevice.ID {
			t.Errorf("cold-sensor (temp=20) should not be in high-temp group")
		}
	}

	// Test 2: Group filtering by boolean field ($.active == true)
	activeGroupID := uuid.NewV7().String()
	_, err = dmgr.Service.CreateDeviceGroup(ctx, services.CreateDeviceGroupInput{
		ID:          activeGroupID,
		Name:        "Active Sensors",
		Description: "Sensors where active is true",
		ParentID:    nil,
		Criteria: []models.DeviceGroupFilterOption{
			{
				Field:           "metadata",
				FilterOperation: int(resources.JsonPathExpression),
				Value:           "$.active == true",
			},
		},
	})
	if err != nil {
		t.Fatalf("failed to create active group: %s", err)
	}

	activeDevices := []models.Device{}
	_, err = client.GetDevicesByGroup(ctx, services.GetDevicesByGroupInput{
		GroupID: activeGroupID,
		ListInput: resources.ListInput[models.Device]{
			ExhaustiveRun: true,
			ApplyFunc: func(d models.Device) {
				activeDevices = append(activeDevices, d)
			},
		},
	})
	if err != nil {
		t.Fatalf("GetDevicesByGroup (active==true) error: %s", err)
	}
	if len(activeDevices) != 2 {
		t.Errorf("expected 2 active devices, got %d", len(activeDevices))
	}
	for _, d := range activeDevices {
		if d.ID == coldDevice.ID {
			t.Errorf("cold-sensor (active=false) should not be in active group")
		}
	}

	// Test 3: Group filtering by string equality ($.env == "production")
	prodGroupID := uuid.NewV7().String()
	_, err = dmgr.Service.CreateDeviceGroup(ctx, services.CreateDeviceGroupInput{
		ID:          prodGroupID,
		Name:        "Production Sensors",
		Description: "Sensors in production environment",
		ParentID:    nil,
		Criteria: []models.DeviceGroupFilterOption{
			{
				Field:           "metadata",
				FilterOperation: int(resources.JsonPathExpression),
				Value:           `$.env == "production"`,
			},
		},
	})
	if err != nil {
		t.Fatalf("failed to create production group: %s", err)
	}

	prodDevices := []models.Device{}
	_, err = client.GetDevicesByGroup(ctx, services.GetDevicesByGroupInput{
		GroupID: prodGroupID,
		ListInput: resources.ListInput[models.Device]{
			ExhaustiveRun: true,
			ApplyFunc: func(d models.Device) {
				prodDevices = append(prodDevices, d)
			},
		},
	})
	if err != nil {
		t.Fatalf("GetDevicesByGroup (env=production) error: %s", err)
	}
	if len(prodDevices) != 1 {
		t.Errorf("expected 1 production device, got %d", len(prodDevices))
	}
	if len(prodDevices) > 0 && prodDevices[0].ID != hotDevice.ID {
		t.Errorf("expected hot-sensor in production group, got %s", prodDevices[0].ID)
	}

	// Test 4: Combined JSONPath with && — active AND temp > 50
	activeHotGroupID := uuid.NewV7().String()
	_, err = dmgr.Service.CreateDeviceGroup(ctx, services.CreateDeviceGroupInput{
		ID:          activeHotGroupID,
		Name:        "Active Hot Sensors",
		Description: "Active sensors with temp > 50",
		ParentID:    nil,
		Criteria: []models.DeviceGroupFilterOption{
			{
				Field:           "metadata",
				FilterOperation: int(resources.JsonPathExpression),
				Value:           "$.active == true && $.temp > 50",
			},
		},
	})
	if err != nil {
		t.Fatalf("failed to create active-hot group: %s", err)
	}

	activeHotDevices := []models.Device{}
	_, err = client.GetDevicesByGroup(ctx, services.GetDevicesByGroupInput{
		GroupID: activeHotGroupID,
		ListInput: resources.ListInput[models.Device]{
			ExhaustiveRun: true,
			ApplyFunc: func(d models.Device) {
				activeHotDevices = append(activeHotDevices, d)
			},
		},
	})
	if err != nil {
		t.Fatalf("GetDevicesByGroup (active && temp>50) error: %s", err)
	}
	if len(activeHotDevices) != 2 {
		t.Errorf("expected 2 active-and-hot devices, got %d", len(activeHotDevices))
	}
	for _, d := range activeHotDevices {
		if d.ID == coldDevice.ID {
			t.Errorf("cold-sensor should not be in active-hot group")
		}
	}

	// Confirm warmDevice is included (active=true, temp=55 > 50)
	foundWarm := false
	for _, d := range activeHotDevices {
		if d.ID == warmDevice.ID {
			foundWarm = true
		}
	}
	if !foundWarm {
		t.Errorf("warm-sensor (active=true, temp=55) should be in active-hot group")
	}
}

// Helper function
//
//go:fix inline
func stringPtr(s string) *string {
	return new(s)
}
