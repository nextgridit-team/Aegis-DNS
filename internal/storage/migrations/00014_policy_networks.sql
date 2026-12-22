-- +goose Up
-- The network scope a policy carries at its own level, stored beside client_ids for the
-- same reason: the publish path re-applies the policy-level scope from the stored row
-- (ingest ruleGroups), so a scope that only existed at authoring time would silently
-- disappear on every path that does not go through the authoring one — a row written by
-- an older build, or a body restored by a policy revert. Comma-joined canonical CIDR
-- strings, empty for "no network scope of its own"; the rule-level scope lives inside
-- rules_json and needs no column.
ALTER TABLE policies ADD COLUMN networks TEXT NOT NULL DEFAULT '';
ALTER TABLE policy_versions ADD COLUMN networks TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE policy_versions DROP COLUMN networks;
ALTER TABLE policies DROP COLUMN networks;
