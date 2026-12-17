-- +goose Up
CREATE TABLE preferences (
    owner_id uuid NOT NULL,
    writer_origin text NOT NULL,
    key text COLLATE "C" NOT NULL CHECK (key ~ '^[a-z][a-z0-9._-]{0,127}$'),
    value json NOT NULL CHECK (octet_length(value::text) <= 65536),
    readers text[] NOT NULL DEFAULT '{}',
    version uuid NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (owner_id, writer_origin, key)
);

-- +goose Down
DROP TABLE preferences;
