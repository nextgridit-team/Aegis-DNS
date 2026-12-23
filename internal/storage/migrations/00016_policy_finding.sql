-- v1.0.89 — containment: a temporary policy can name the finding it responds to.
--
-- The column is provenance, not enforcement: the rule content a containment compiles
-- lives in the policy's versions exactly as any other policy's does, so nothing in
-- the evaluator changes. What the column carries is the both-way link the operator
-- reads - the policy says which finding produced it, the finding's containment view
-- finds it again - and it stays immutable through updates and reverts on purpose:
-- an edit changes what a containment enforces, never what it was born from.
--
-- The default is empty rather than NULL because every policy written before the
-- column exists - and every policy created outside the containment path, which
-- remains open - has no finding to name. '' is that absence, and the empty string
-- is also what the row scanner returns for the new field either way, so old rows
-- and new code read the same value without a COALESCE.

-- +goose Up
ALTER TABLE policies ADD COLUMN finding_id TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_policies_finding ON policies (finding_id);

-- +goose Down
DROP INDEX idx_policies_finding;
ALTER TABLE policies DROP COLUMN finding_id;
