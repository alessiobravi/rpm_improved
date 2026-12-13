// Package backup makes and restores an encrypted copy of the whole control
// plane.
//
// The database IS the control plane. Bundles are re-rendered on the next
// apply, the GeoIP database is downloadable, and the proxies hold nothing
// that is not derived. Lose the database and you lose every certificate's
// PRIVATE KEY -- which is stored there in the clear -- every user account,
// every access-list credential, and every DNS provider credential.
//
// That inventory is why the archive is encrypted rather than merely
// written somewhere safe. An unencrypted dump of this database is a file
// that grants its holder every certificate you have.
package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

// Magic identifies the format and its version. A restore that reads
// something else must say so plainly rather than producing gibberish and
// a decryption error that sounds like a wrong password.
var magic = [8]byte{'R', 'P', 'M', 'B', 'A', 'K', 0, 1}

const (
	saltLen   = 16
	nonceLen  = 12
	keyLen    = 32
	chunkSize = 1 << 20 // 1 MiB of plaintext per sealed chunk

	// Argon2id parameters for the archive key. Deliberately heavier than
	// the login parameters: a login happens while someone waits, and an
	// archive is opened once, by someone who already expects to wait.
	argonTime    = 4
	argonMemory  = 256 * 1024
	argonThreads = 4
)

// Manifest travels in the clear at the head of the file, so `file` and a
// human can both tell what an archive is without the passphrase.
//
// It carries no secret. Schema version matters most: restoring a NEWER
// schema into an older binary would half-work and corrupt quietly, so the
// restore refuses it.
type Manifest struct {
	Format    string    `json:"format"`
	CreatedAt time.Time `json:"created_at"`
	Version   string    `json:"rpm_version"`
	Schema    int       `json:"schema_version"`
	Database  string    `json:"database"`
	Host      string    `json:"created_on,omitempty"`
	// Counts are for the operator's confidence, not for logic. "4 hosts"
	// when you expected 400 is the cheapest possible check that the right
	// database was dumped.
	Counts map[string]int `json:"row_counts,omitempty"`
}

// Write produces the archive: manifest, salt, then sealed chunks.
func Write(out io.Writer, passphrase string, m Manifest, plaintext io.Reader) error {
	if len(passphrase) < 12 {
		return errors.New(
			"the passphrase must be at least 12 characters: this archive contains every " +
				"private key you hold")
	}
	mj, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if _, err := out.Write(magic[:]); err != nil {
		return err
	}
	if err := binary.Write(out, binary.BigEndian, uint32(len(mj))); err != nil {
		return err
	}
	if _, err := out.Write(mj); err != nil {
		return err
	}

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	if _, err := out.Write(salt); err != nil {
		return err
	}
	gcm, err := aead(passphrase, salt)
	if err != nil {
		return err
	}

	buf := make([]byte, chunkSize)
	var counter uint64
	for {
		n, rerr := io.ReadFull(plaintext, buf)
		if n > 0 {
			// The nonce is a counter, not random. With a per-archive key
			// and a counter there can be no repeat; random nonces at this
			// chunk count would be safe too, but a counter makes it
			// impossible rather than improbable.
			nonce := make([]byte, nonceLen)
			binary.BigEndian.PutUint64(nonce[4:], counter)
			sealed := gcm.Seal(nil, nonce, buf[:n], nil)
			if err := binary.Write(out, binary.BigEndian, uint32(len(sealed))); err != nil {
				return err
			}
			if _, err := out.Write(sealed); err != nil {
				return err
			}
			counter++
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	// A zero-length frame marks a COMPLETE archive. Without it a
	// truncated file -- a full disk, a killed process -- restores
	// silently as far as it got, which is worse than failing.
	return binary.Write(out, binary.BigEndian, uint32(0))
}

// ReadManifest reads the header without needing the passphrase.
func ReadManifest(in io.Reader) (*Manifest, error) {
	var got [8]byte
	if _, err := io.ReadFull(in, got[:]); err != nil {
		return nil, errors.New("this file is too short to be an RPM backup")
	}
	if got != magic {
		return nil, errors.New("this is not an RPM backup archive")
	}
	var n uint32
	if err := binary.Read(in, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	if n > 1<<20 {
		return nil, errors.New("this archive's header is implausibly large; it is probably corrupt")
	}
	mj := make([]byte, n)
	if _, err := io.ReadFull(in, mj); err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(mj, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// Read decrypts an archive. The reader must be positioned exactly where
// ReadManifest left it.
func Read(in io.Reader, passphrase string, out io.Writer) error {
	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(in, salt); err != nil {
		return err
	}
	gcm, err := aead(passphrase, salt)
	if err != nil {
		return err
	}
	var counter uint64
	for {
		var n uint32
		if err := binary.Read(in, binary.BigEndian, &n); err != nil {
			if err == io.EOF {
				return errors.New(
					"this archive ends without its completion marker, so it was never " +
						"finished -- most likely the disk filled or the process was killed")
			}
			return err
		}
		if n == 0 {
			return nil // complete
		}
		if n > chunkSize+64 {
			return errors.New("this archive is corrupt: a chunk claims an impossible size")
		}
		sealed := make([]byte, n)
		if _, err := io.ReadFull(in, sealed); err != nil {
			return errors.New("this archive is truncated")
		}
		nonce := make([]byte, nonceLen)
		binary.BigEndian.PutUint64(nonce[4:], counter)
		plain, err := gcm.Open(nil, nonce, sealed, nil)
		if err != nil {
			if counter == 0 {
				return errors.New("wrong passphrase, or this archive is damaged")
			}
			// Past the first chunk a failure is tampering or corruption,
			// not a wrong passphrase -- saying "wrong passphrase" here
			// would send someone hunting for the right one forever.
			return fmt.Errorf("this archive failed its integrity check at chunk %d", counter)
		}
		if _, err := out.Write(plain); err != nil {
			return err
		}
		counter++
	}
}

func aead(passphrase string, salt []byte) (cipher.AEAD, error) {
	key := argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemory, argonThreads, keyLen)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// PgDump streams a dump of the database.
//
// pg_dump rather than our own SQL: it is the authority on dumping
// Postgres, it tracks the server's own features, and a hand-rolled dump
// silently loses a column the first time a migration adds one.
func PgDump(dsn string) (io.ReadCloser, *exec.Cmd, error) {
	bin, err := exec.LookPath("pg_dump")
	if err != nil {
		return nil, nil, errors.New(
			"pg_dump is not on PATH in this image; backups need the postgresql-client package")
	}
	cmd := exec.Command(bin,
		"--dbname="+dsn,
		// A single transaction, so the dump is one consistent moment even
		// while the panel is in use.
		"--serializable-deferrable",
		"--no-owner", "--no-privileges",
		// Plain SQL with explicit column lists: it restores into a schema
		// that has since gained columns, which a COPY-based custom dump
		// does not.
		"--format=plain", "--column-inserts",
		"--clean", "--if-exists",
	)
	cmd.Stderr = os.Stderr
	r, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return r, cmd, nil
}

// PsqlRestore feeds SQL back in.
func PsqlRestore(dsn string) (io.WriteCloser, *exec.Cmd, error) {
	bin, err := exec.LookPath("psql")
	if err != nil {
		return nil, nil, errors.New(
			"psql is not on PATH in this image; restore needs the postgresql-client package")
	}
	cmd := exec.Command(bin, "--dbname="+dsn, "--quiet",
		// Stop at the first error rather than carrying on and leaving a
		// half-restored database that looks like it worked.
		"--set=ON_ERROR_STOP=1", "--single-transaction")
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	w, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return w, cmd, nil
}

// Redact removes the password from a DSN so it can appear in a log.
func Redact(dsn string) string {
	if i := strings.Index(dsn, "://"); i >= 0 {
		rest := dsn[i+3:]
		if at := strings.Index(rest, "@"); at >= 0 {
			if c := strings.Index(rest[:at], ":"); c >= 0 {
				return dsn[:i+3] + rest[:c] + ":***" + rest[at:]
			}
		}
	}
	return dsn
}
