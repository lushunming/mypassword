package core

import (
	"database/sql"
	"embed"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed init.sql
var schemaFS embed.FS

type VaultConfig struct {
	ID                int
	PBEIterations     int
	B64PBESalt        string
	B64EncryptedDEK   string
	B64EncryptedDEKIV string
}

type StoredItem struct {
	ID        int64
	Favorite  bool
	Deleted   bool
	ItemType  int
	B64Data   string
	B64DataIV string
	UpdatedAt int64
}

type DB struct {
	path string
	conn *sql.DB
	mu   sync.Mutex
}

func OpenDB(path string) (*DB, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	_, statErr := os.Stat(path)
	exists := statErr == nil
	dsn := path + "?_pragma=busy_timeout(5000)"
	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	conn.SetMaxOpenConns(1)
	conn.SetMaxIdleConns(1)
	db := &DB{path: path, conn: conn}
	if exists {
		db.Backup()
		return db, nil
	}
	if err := db.initSchema(); err != nil {
		conn.Close()
		return nil, err
	}
	return db, nil
}

func (db *DB) initSchema() error {
	raw, err := schemaFS.ReadFile("init.sql")
	if err != nil {
		return err
	}
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	for _, statement := range splitSQL(string(raw)) {
		if strings.TrimSpace(statement) == "" {
			continue
		}
		if _, err := tx.Exec(statement); err != nil {
			tx.Rollback()
			return fmt.Errorf("init schema: %w", err)
		}
	}
	return tx.Commit()
}

// splitSQL removes -- comments and splits on semicolons outside string literals.
func splitSQL(script string) []string {
	var clean strings.Builder
	for _, line := range strings.Split(script, "\n") {
		inString := false
		for i := 0; i < len(line); i++ {
			if line[i] == '\'' {
				inString = !inString
			}
			if !inString && i+1 < len(line) && line[i] == '-' && line[i+1] == '-' {
				break
			}
			clean.WriteByte(line[i])
		}
		clean.WriteByte('\n')
	}
	var out []string
	var current strings.Builder
	inString := false
	for i := 0; i < clean.Len(); i++ {
		ch := clean.String()[i]
		if ch == '\'' {
			inString = !inString
		}
		if ch == ';' && !inString {
			out = append(out, current.String())
			current.Reset()
			continue
		}
		current.WriteByte(ch)
	}
	if strings.TrimSpace(current.String()) != "" {
		out = append(out, current.String())
	}
	return out
}

func (db *DB) Close() error { return db.conn.Close() }

// Backup rotates db -> db.bak -> ... -> db.bak9, at most once per day.
func (db *DB) Backup() {
	db.mu.Lock()
	defer db.mu.Unlock()
	backup := db.path + ".bak"
	if info, err := os.Stat(backup); err == nil {
		if info.ModTime().Format("2006-01-02") == time.Now().Format("2006-01-02") {
			return
		}
	}
	for i := 9; i >= 1; i-- {
		src := backup
		if i > 1 {
			src = fmt.Sprintf("%s.bak%d", db.path, i-1)
		}
		dst := fmt.Sprintf("%s.bak%d", db.path, i)
		if _, err := os.Stat(src); err == nil {
			_ = os.Remove(dst)
			if err := os.Rename(src, dst); err != nil {
				log.Printf("db backup rotate failed: %v", err)
			}
		}
	}
	if err := copyFile(db.path, backup); err != nil {
		log.Printf("db backup failed: %v", err)
		return
	}
	now := time.Now()
	_ = os.Chtimes(backup, now, now)
}

func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o644)
}

func (db *DB) QueryVaultConfig() (*VaultConfig, error) {
	row := db.conn.QueryRow(`SELECT id, pbe_iterations, b64_pbe_salt, b64_encrypted_dek, b64_encrypted_dek_iv FROM VaultConfig WHERE id = 1`)
	var c VaultConfig
	if err := row.Scan(&c.ID, &c.PBEIterations, &c.B64PBESalt, &c.B64EncryptedDEK, &c.B64EncryptedDEKIV); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return &c, nil
}

func (db *DB) ReplaceVaultConfig(c *VaultConfig) error {
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM VaultConfig WHERE id = 1`); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`INSERT INTO VaultConfig (id, pbe_iterations, b64_pbe_salt, b64_encrypted_dek, b64_encrypted_dek_iv) VALUES (?, ?, ?, ?, ?)`,
		c.ID, c.PBEIterations, c.B64PBESalt, c.B64EncryptedDEK, c.B64EncryptedDEKIV); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (db *DB) GetSetting(key string) (string, bool, error) {
	var value string
	err := db.conn.QueryRow(`SELECT setting_value FROM VaultSetting WHERE setting_key = ?`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	return value, err == nil, err
}

func (db *DB) SetSetting(key, value string) error {
	_, err := db.conn.Exec(`INSERT INTO VaultSetting (setting_key, setting_value) VALUES (?, ?)
		ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value`, key, value)
	return err
}

func (db *DB) QueryAppVersion() int {
	var version int
	if err := db.conn.QueryRow(`SELECT version FROM VaultVersion WHERE id = 2`).Scan(&version); err != nil {
		return 0
	}
	return version
}

func (db *DB) QueryDataVersion() int {
	var version int
	if err := db.conn.QueryRow(`SELECT version FROM VaultVersion WHERE id = 1`).Scan(&version); err != nil {
		return 0
	}
	return version
}

func scanStoredItem(scan func(...any) error) (*StoredItem, error) {
	var item StoredItem
	var favorite, deleted int64
	var updated sql.NullInt64
	if err := scan(&item.ID, &favorite, &deleted, &item.ItemType, &item.B64Data, &item.B64DataIV, &updated); err != nil {
		return nil, err
	}
	item.Favorite, item.Deleted = favorite != 0, deleted != 0
	item.UpdatedAt = updated.Int64
	return &item, nil
}

func (db *DB) GetItem(id int64) (*StoredItem, error) {
	row := db.conn.QueryRow(`SELECT id, favorite, deleted, item_type, b64_encrypted_data, b64_encrypted_data_iv, updated_at FROM Item WHERE id = ?`, id)
	item, err := scanStoredItem(row.Scan)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return item, err
}

func (db *DB) GetItems(itemType int) ([]*StoredItem, error) {
	query := `SELECT id, favorite, deleted, item_type, b64_encrypted_data, b64_encrypted_data_iv, updated_at FROM Item`
	args := []any{}
	if itemType > 0 {
		query += ` WHERE item_type = ?`
		args = append(args, itemType)
	}
	rows, err := db.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*StoredItem
	for rows.Next() {
		item, err := scanStoredItem(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (db *DB) GetExtension(id int64) (*ExtensionConfig, error) {
	row := db.conn.QueryRow(`SELECT id, approve, name, device, seed FROM ExtensionConfig WHERE id = ?`, id)
	var config ExtensionConfig
	var approve int64
	if err := row.Scan(&config.ID, &approve, &config.Name, &config.Device, &config.Seed); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	config.Approve = approve != 0
	return &config, nil
}

func (db *DB) GetExtensions() ([]*ExtensionConfig, error) {
	rows, err := db.conn.Query(`SELECT id, approve, name, device, seed FROM ExtensionConfig ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ExtensionConfig
	for rows.Next() {
		var config ExtensionConfig
		var approve int64
		if err := rows.Scan(&config.ID, &approve, &config.Name, &config.Device, &config.Seed); err != nil {
			return nil, err
		}
		config.Approve = approve != 0
		out = append(out, &config)
	}
	return out, rows.Err()
}

func (db *DB) InsertExtension(config *ExtensionConfig) error {
	_, err := db.conn.Exec(`INSERT INTO ExtensionConfig (id, approve, name, device, seed) VALUES (?, ?, ?, ?, ?)`,
		config.ID, boolInt(config.Approve), config.Name, config.Device, config.Seed)
	return err
}

func (db *DB) SetExtensionApprove(id int64, approve bool) error {
	_, err := db.conn.Exec(`UPDATE ExtensionConfig SET approve = ? WHERE id = ?`, boolInt(approve), id)
	return err
}

func (db *DB) DeleteExtension(id int64) error {
	_, err := db.conn.Exec(`DELETE FROM ExtensionConfig WHERE id = ?`, id)
	return err
}

func (db *DB) InsertItem(item *StoredItem) error {
	_, err := db.conn.Exec(`INSERT INTO Item (id, favorite, deleted, item_type, b64_encrypted_data, b64_encrypted_data_iv, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		item.ID, boolInt(item.Favorite), boolInt(item.Deleted), item.ItemType, item.B64Data, item.B64DataIV, item.UpdatedAt)
	return err
}

func (db *DB) SetItemFlags(id int64, deleted bool, updatedAt int64) error {
	_, err := db.conn.Exec(`UPDATE Item SET deleted = ?, updated_at = ? WHERE id = ?`, boolInt(deleted), updatedAt, id)
	return err
}

func (db *DB) SetFavorite(id int64, favorite bool) error {
	_, err := db.conn.Exec(`UPDATE Item SET favorite = ? WHERE id = ?`, boolInt(favorite), id)
	return err
}

func (db *DB) SaveItemUpdate(item *StoredItem) error {
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO ItemHistory (hid, rid, b64_encrypted_data, b64_encrypted_data_iv, updated_at)
		SELECT ?, id, b64_encrypted_data, b64_encrypted_data_iv, updated_at FROM Item WHERE id = ?`, NextID(), item.ID); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`UPDATE Item SET b64_encrypted_data = ?, b64_encrypted_data_iv = ?, updated_at = ? WHERE id = ?`,
		item.B64Data, item.B64DataIV, item.UpdatedAt, item.ID); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`UPDATE VaultVersion SET version = version + 1 WHERE id = 1`); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (db *DB) IncDataVersion() error {
	_, err := db.conn.Exec(`UPDATE VaultVersion SET version = version + 1 WHERE id = 1`)
	return err
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
