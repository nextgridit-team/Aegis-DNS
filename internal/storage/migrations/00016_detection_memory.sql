-- +goose Up
-- What a detector learned over days or weeks, so that a restart does not start the learning
-- again. The rows change in the transaction that moves detection_cursor, so they always match
-- the position the next pass reads from. Key and value belong to the detector; the number of
-- rows is bounded by its own caps, and it removes what it forgets.
CREATE TABLE detection_memory (
    detector TEXT NOT NULL CHECK (detector <> ''),
    key      TEXT NOT NULL CHECK (key <> ''),
    value    BLOB NOT NULL,
    PRIMARY KEY (detector, key)
) WITHOUT ROWID;

-- +goose Down
DROP TABLE detection_memory;
