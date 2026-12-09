-- KMIP C4: AES keys in the REST view of keys.
--
-- kms_keys_view lists one row per key: each private object with its public object, each public object without a
-- private one, and now each SymmetricKey object. An AES key has no public object, so its public_key_id and public_key
-- are NULL (the C2 view gave a key without link its own id), and has_private_key is false. Same columns, same order.

-- +goose Up
CREATE OR REPLACE VIEW kms_keys_view AS
SELECT o.id,
       CASE WHEN o.object_type = 'SymmetricKey' THEN NULL ELSE COALESCE(pl.linked_object_id, o.id) END AS public_key_id,
       COALESCE(o.engine_id, lk.engine_id) AS engine_id,
       o.engine_key_id,
       o.digest,
       o.object_type = 'PrivateKey' AS has_private_key,
       o.name,
       o.metadata,
       o.object_type,
       o.state,
       o.cryptographic_usage_mask,
       o.cryptographic_algorithm AS algorithm,
       o.cryptographic_length AS size,
       pk.key_value AS public_key,
       o.initial_date AS creation_ts,
       COALESCE((SELECT jsonb_agg(a.attribute_value->>'value' ORDER BY a.attribute_index) FROM object_attributes a
                 WHERE a.object_id = o.id AND a.attribute_name = 'Alternative Name'), '[]'::jsonb) AS aliases,
       COALESCE((SELECT jsonb_agg(a.attribute_value #>> '{}' ORDER BY a.attribute_index) FROM object_attributes a
                 WHERE a.object_id = o.id AND a.attribute_name = 'Object Group'), '[]'::jsonb) AS tags
FROM managed_objects o
LEFT JOIN object_links pl ON pl.object_id = o.id AND pl.link_type = 'PublicKeyLink'
LEFT JOIN public_keys pk ON pk.object_id = COALESCE(pl.linked_object_id, o.id)
LEFT JOIN LATERAL (SELECT l.engine_id FROM legacy_key_ids l WHERE l.object_id = o.id ORDER BY l.engine_id LIMIT 1) lk
       ON o.engine_id IS NULL
WHERE o.object_type IN ('PrivateKey', 'SymmetricKey')
   OR (o.object_type = 'PublicKey'
       AND NOT EXISTS (SELECT 1 FROM object_links x WHERE x.object_id = o.id AND x.link_type = 'PrivateKeyLink'));

-- +goose Down
-- The C2 view, without symmetric keys.
CREATE OR REPLACE VIEW kms_keys_view AS
SELECT o.id,
       COALESCE(pl.linked_object_id, o.id) AS public_key_id,
       COALESCE(o.engine_id, lk.engine_id) AS engine_id,
       o.engine_key_id,
       o.digest,
       o.object_type = 'PrivateKey' AS has_private_key,
       o.name,
       o.metadata,
       o.object_type,
       o.state,
       o.cryptographic_usage_mask,
       o.cryptographic_algorithm AS algorithm,
       o.cryptographic_length AS size,
       pk.key_value AS public_key,
       o.initial_date AS creation_ts,
       COALESCE((SELECT jsonb_agg(a.attribute_value->>'value' ORDER BY a.attribute_index) FROM object_attributes a
                 WHERE a.object_id = o.id AND a.attribute_name = 'Alternative Name'), '[]'::jsonb) AS aliases,
       COALESCE((SELECT jsonb_agg(a.attribute_value #>> '{}' ORDER BY a.attribute_index) FROM object_attributes a
                 WHERE a.object_id = o.id AND a.attribute_name = 'Object Group'), '[]'::jsonb) AS tags
FROM managed_objects o
LEFT JOIN object_links pl ON pl.object_id = o.id AND pl.link_type = 'PublicKeyLink'
LEFT JOIN public_keys pk ON pk.object_id = COALESCE(pl.linked_object_id, o.id)
LEFT JOIN LATERAL (SELECT l.engine_id FROM legacy_key_ids l WHERE l.object_id = o.id ORDER BY l.engine_id LIMIT 1) lk
       ON o.engine_id IS NULL
WHERE o.object_type = 'PrivateKey'
   OR (o.object_type = 'PublicKey'
       AND NOT EXISTS (SELECT 1 FROM object_links x WHERE x.object_id = o.id AND x.link_type = 'PrivateKeyLink'));
