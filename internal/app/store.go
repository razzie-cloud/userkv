package app

import (
	"context"
	"database/sql"
	"errors"

	"github.com/google/uuid"
	"github.com/razzie-cloud/userkv/internal/gatewayidentity"
)

func etag(version string) string { return `"` + version + `"` }

func (s *server) get(ctx context.Context, id gatewayidentity.Identity, writer, key string) response {
	var version string
	var value []byte
	err := s.db.QueryRowContext(ctx, `
 SELECT version::text, CASE WHEN writer_origin=$4 OR '*'=ANY(readers) OR $4=ANY(readers)
 THEN value::text END FROM preferences WHERE owner_id=$1 AND writer_origin=$2 AND key=$3`,
		id.User, writer, key, id.App).Scan(&version, &value)
	if errors.Is(err, sql.ErrNoRows) {
		return status(404)
	}
	if err != nil {
		return status(503)
	}
	if value == nil {
		return status(403)
	}
	return response{200, etag(version), value}
}

type mutation struct {
	key, tag string
	delete   bool
	readers  []string
	value    []byte
}

func (s *server) write(ctx context.Context, id gatewayidentity.Identity, m mutation) response {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return status(503)
	}
	defer tx.Rollback()
	// Use a separate statement so the next snapshot includes the preceding writer.
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", id.User); err != nil {
		return status(503)
	}
	var version string
	var oldSize int
	err = tx.QueryRowContext(ctx, `SELECT version::text,octet_length(value::text) FROM preferences
 WHERE owner_id=$1 AND writer_origin=$2 AND key=$3`, id.User, id.App, m.key).Scan(&version, &oldSize)
	missing := errors.Is(err, sql.ErrNoRows)
	if err != nil && !missing {
		return status(503)
	}
	if missing && m.tag != "" || !missing && m.tag != etag(version) {
		return status(412)
	}
	result := status(204)
	if m.delete {
		_, err = tx.ExecContext(ctx, `DELETE FROM preferences WHERE owner_id=$1 AND writer_origin=$2 AND key=$3`, id.User, id.App, m.key)
	} else {
		var count, total int
		err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(octet_length(value::text)),0) FROM preferences WHERE owner_id=$1`, id.User).Scan(&count, &total)
		if err != nil {
			return status(503)
		}
		if missing && count >= 256 || total-oldSize+len(m.value) > 1<<20 {
			return status(409)
		}
		version = uuid.NewString()
		result.tag = etag(version)
		if missing {
			result.status = 201
			_, err = tx.ExecContext(ctx, `INSERT INTO preferences(owner_id,writer_origin,key,value,version,readers)
 VALUES($1,$2,$3,$4,$5,coalesce($6::text[],'{}'))`, id.User, id.App, m.key, string(m.value), version, m.readers)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE preferences SET value=$4,version=$5,readers=coalesce($6::text[],readers),updated_at=clock_timestamp()
 WHERE owner_id=$1 AND writer_origin=$2 AND key=$3`, id.User, id.App, m.key, string(m.value), version, m.readers)
		}
	}
	if err != nil || tx.Commit() != nil {
		return status(503)
	}
	return result
}
