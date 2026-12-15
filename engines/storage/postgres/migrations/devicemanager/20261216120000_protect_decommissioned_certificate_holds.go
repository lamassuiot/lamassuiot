package devicemanager

import (
	"context"
	"database/sql"
	"errors"
	"log"

	"github.com/pressly/goose/v3"
)

func Register20261216120000ProtectDecommissionedCertificateHolds() {
	goose.AddMigrationContext(upProtectDecommissionedCertificateHolds, downProtectDecommissionedCertificateHolds)
}

func upProtectDecommissionedCertificateHolds(ctx context.Context, tx *sql.Tx) error {
	// Standalone installations need a CA schema only if there are retired identities to inspect.
	var hasIdentities, hasCA bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM devices WHERE status = 'DECOMMISSIONED' AND identity_slot IS NOT NULL
	), to_regclass('ca.certificates') IS NOT NULL`).Scan(&hasIdentities, &hasCA)
	if err != nil || !hasIdentities {
		return err
	}
	if !hasCA {
		return errors.New("ca.certificates is required to protect certificates of decommissioned devices")
	}

	_, err = tx.ExecContext(ctx, `DO $$
DECLARE
    missing_device text;
    missing_serial text;
BEGIN
    SELECT device.id INTO missing_device
    FROM devices AS device
    WHERE device.status = 'DECOMMISSIONED' AND device.identity_slot IS NOT NULL
      AND (jsonb_typeof(device.identity_slot) <> 'object' OR
           COALESCE(jsonb_typeof(device.identity_slot->'versions'), 'null') NOT IN ('object', 'null'))
    LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'invalid identity slot for decommissioned device %; cannot inspect certificate versions', missing_device;
    END IF;

    -- A slot may reference another entity's certificate. Prefer explicit attachment metadata; older certificates
    -- without a device ID use their subject CN. Never treat a CA certificate as a device identity.
    SELECT device.id, version.value INTO missing_device, missing_serial
    FROM devices AS device
    CROSS JOIN LATERAL jsonb_each_text(
        CASE WHEN jsonb_typeof(device.identity_slot->'versions') = 'object'
             THEN device.identity_slot->'versions' ELSE '{}'::jsonb END
    ) AS version
    JOIN ca.certificates AS certificate ON certificate.serial_number = version.value
    WHERE device.status = 'DECOMMISSIONED'
      AND certificate.status = 'REVOKED'
      AND certificate.revocation_reason = 'CertificateHold'
      AND certificate.metadata ? 'lamassu.io/ca/suspended-by-cascade'
      AND (certificate.is_ca IS TRUE OR
           jsonb_typeof(certificate.metadata->'lamassu.io/ra/attached-to') <> 'object' OR
           jsonb_typeof(certificate.metadata->'lamassu.io/ra/attached-to'->'device_id') <> 'string' OR
           COALESCE(NULLIF(certificate.metadata->'lamassu.io/ra/attached-to'->>'device_id', ''),
                    certificate.subject_common_name) IS DISTINCT FROM device.id)
    LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'ambiguous certificate % for decommissioned device %; verify its ownership', missing_serial, missing_device;
    END IF;

    -- Do not protect a retired device by changing a certificate also referenced by a live device.
    SELECT retired.id, retired_version.value INTO missing_device, missing_serial
    FROM devices AS retired
    CROSS JOIN LATERAL jsonb_each_text(
        CASE WHEN jsonb_typeof(retired.identity_slot->'versions') = 'object'
             THEN retired.identity_slot->'versions' ELSE '{}'::jsonb END
    ) AS retired_version
    JOIN ca.certificates AS certificate ON certificate.serial_number = retired_version.value
    JOIN devices AS live ON live.status IS DISTINCT FROM 'DECOMMISSIONED'
    CROSS JOIN LATERAL jsonb_each_text(
        CASE WHEN jsonb_typeof(live.identity_slot->'versions') = 'object'
             THEN live.identity_slot->'versions' ELSE '{}'::jsonb END
    ) AS live_version
    WHERE retired.status = 'DECOMMISSIONED'
      AND certificate.status = 'REVOKED'
      AND certificate.revocation_reason = 'CertificateHold'
      AND certificate.metadata ? 'lamassu.io/ca/suspended-by-cascade'
      AND live_version.value = retired_version.value
    LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'ambiguous certificate % for decommissioned device %; also referenced by another device', missing_serial, missing_device;
    END IF;

    UPDATE ca.certificates AS certificate
    SET metadata = certificate.metadata - 'lamassu.io/ca/suspended-by-cascade'
    WHERE certificate.status = 'REVOKED'
      AND certificate.revocation_reason = 'CertificateHold'
      AND certificate.metadata ? 'lamassu.io/ca/suspended-by-cascade'
      AND EXISTS (
          SELECT 1
          FROM devices AS device
          CROSS JOIN LATERAL jsonb_each_text(
              CASE WHEN jsonb_typeof(device.identity_slot->'versions') = 'object'
                   THEN device.identity_slot->'versions' ELSE '{}'::jsonb END
          ) AS version
          WHERE device.status = 'DECOMMISSIONED'
            AND version.value = certificate.serial_number
      );
END $$;`)
	if err != nil {
		return err
	}

	// Deleted certificates and incomplete CA restores look alike. Report missing
	// references through the runner because pgx drops PostgreSQL notices by default.
	rows, err := tx.QueryContext(ctx, `
		SELECT DISTINCT device.id, version.value
		FROM devices AS device
		CROSS JOIN LATERAL jsonb_each_text(
			CASE WHEN jsonb_typeof(device.identity_slot->'versions') = 'object'
			     THEN device.identity_slot->'versions' ELSE '{}'::jsonb END
		) AS version
		WHERE device.status = 'DECOMMISSIONED' AND version.value <> ''
		  AND NOT EXISTS (SELECT 1 FROM ca.certificates WHERE serial_number = version.value)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var deviceID, serial string
		if err := rows.Scan(&deviceID, &serial); err != nil {
			return err
		}
		log.Printf("WARNING missing certificate %q for decommissioned device %q in ca.certificates. Verify the CA data before releasing any holds.", serial, deviceID)
	}
	return rows.Err()
}

func downProtectDecommissionedCertificateHolds(context.Context, *sql.Tx) error {
	// The original marker cannot be reconstructed safely. Keep the certificates protected.
	return nil
}
