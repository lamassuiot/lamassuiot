-- +goose Up
-- +goose StatementBegin
DO $$
DECLARE
    missing_device text;
    missing_serial text;
BEGIN
    -- Standalone device-manager installations may not have a CA schema. A fresh installation has nothing to repair,
    -- but an existing retired identity must not be silently marked as migrated without inspecting its certificates.
    IF to_regclass('ca.certificates') IS NULL THEN
        IF EXISTS (
            SELECT 1 FROM devices
            WHERE status = 'DECOMMISSIONED' AND identity_slot IS NOT NULL
        ) THEN
            RAISE EXCEPTION 'ca.certificates is required to protect certificates of decommissioned devices';
        END IF;
        RETURN;
    END IF;

    SELECT device.id INTO missing_device
    FROM devices AS device
    WHERE device.status = 'DECOMMISSIONED' AND device.identity_slot IS NOT NULL
      AND (jsonb_typeof(device.identity_slot) <> 'object' OR
           COALESCE(jsonb_typeof(device.identity_slot->'versions'), 'null') NOT IN ('object', 'null'))
    LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'invalid identity slot for decommissioned device %; cannot inspect certificate versions', missing_device;
    END IF;

    -- Do not silently succeed against a different or incomplete CA database.
    SELECT device.id, version.value INTO missing_device, missing_serial
    FROM devices AS device
    CROSS JOIN LATERAL jsonb_each_text(
        CASE WHEN jsonb_typeof(device.identity_slot->'versions') = 'object'
             THEN device.identity_slot->'versions' ELSE '{}'::jsonb END
    ) AS version
    LEFT JOIN ca.certificates AS certificate ON certificate.serial_number = version.value
    WHERE device.status = 'DECOMMISSIONED' AND version.value <> '' AND certificate.serial_number IS NULL
    LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'missing certificate % for decommissioned device %; check that CA and device data share this database', missing_serial, missing_device;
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
END $$;
-- +goose StatementEnd

-- +goose Down
-- The original cascade marker cannot be reconstructed safely; keep the certificates protected on rollback.
SELECT 1;
