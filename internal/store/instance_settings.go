package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// InstanceSetting is one persisted runtime setting override. Sealed secret
// bytes never serialize to API responses or logs.
type InstanceSetting struct {
	Key            string     `json:"key"`
	Value          string     `json:"value,omitempty"`
	IsSecret       bool       `json:"is_secret"`
	EncryptedValue []byte     `json:"-"`
	Nonce          []byte     `json:"-"`
	Revision       int        `json:"revision"`
	UpdatedBy      *uuid.UUID `json:"updated_by,omitempty"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

const instanceSettingCols = `key, value, is_secret, encrypted_value, nonce, revision, updated_by, updated_at`

func scanInstanceSetting(row pgx.Row) (InstanceSetting, error) {
	var s InstanceSetting
	err := row.Scan(&s.Key, &s.Value, &s.IsSecret, &s.EncryptedValue, &s.Nonce, &s.Revision, &s.UpdatedBy, &s.UpdatedAt)
	return s, err
}

// ListInstanceSettings returns all persisted overrides ordered by key.
func (s *Store) ListInstanceSettings(ctx context.Context) ([]InstanceSetting, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+instanceSettingCols+` FROM instance_settings ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InstanceSetting{}
	for rows.Next() {
		item, err := scanInstanceSetting(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetInstanceSetting returns one override by key.
func (s *Store) GetInstanceSetting(ctx context.Context, key string) (InstanceSetting, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+instanceSettingCols+` FROM instance_settings WHERE key=$1`, key)
	item, err := scanInstanceSetting(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return InstanceSetting{}, ErrNotFound
	}
	return item, err
}

// UpsertInstanceSetting stores an override, incrementing revision atomically.
func (s *Store) UpsertInstanceSetting(ctx context.Context, setting InstanceSetting) (InstanceSetting, error) {
	if setting.Key == "" {
		return InstanceSetting{}, errors.New("setting key is required")
	}
	if setting.IsSecret && (len(setting.EncryptedValue) == 0 || len(setting.Nonce) == 0) {
		return InstanceSetting{}, errors.New("secret setting requires sealed ciphertext and nonce")
	}
	if !setting.IsSecret && len(setting.EncryptedValue) > 0 {
		return InstanceSetting{}, errors.New("non-secret setting must not carry sealed bytes")
	}
	value := setting.Value
	if setting.IsSecret {
		value = ""
	}
	row := s.pool.QueryRow(ctx, `
		INSERT INTO instance_settings (key, value, is_secret, encrypted_value, nonce, revision, updated_by, updated_at)
		VALUES ($1,$2,$3,$4,$5,1,$6,now())
		ON CONFLICT (key) DO UPDATE SET
			value = EXCLUDED.value,
			is_secret = EXCLUDED.is_secret,
			encrypted_value = EXCLUDED.encrypted_value,
			nonce = EXCLUDED.nonce,
			revision = instance_settings.revision + 1,
			updated_by = EXCLUDED.updated_by,
			updated_at = now()
		RETURNING `+instanceSettingCols,
		setting.Key, value, setting.IsSecret, setting.EncryptedValue, setting.Nonce, setting.UpdatedBy)
	return scanInstanceSetting(row)
}

// DeleteInstanceSetting removes an override. It returns false when absent.
func (s *Store) DeleteInstanceSetting(ctx context.Context, key string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM instance_settings WHERE key=$1`, key)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
