package internxt

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/internxt/rclone-adapter/config"
	"github.com/internxt/rclone-adapter/endpoints"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/lib/encoder"
	"github.com/rclone/rclone/lib/oauthutil"
	"github.com/rclone/rclone/lib/pacer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

// storedFile is a file as the service holds it: a (plainName, type) pair
// split however the client that uploaded it chose to split it.
type storedFile struct {
	uuid      string
	plainName string
	fileType  string
}

// wireType renders a stored type the way the service does: a file with no
// extension comes back as JSON null, not an empty string.
func wireType(fileType string) any {
	if fileType == "" {
		return nil
	}
	return fileType
}

// existenceServer answers the existence check and file meta endpoints from
// files, matching plainName exactly and only constraining type when the
// criterion supplies one, as the service does.
func existenceServer(t *testing.T, stored []storedFile) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/meta") {
			uuid := strings.Split(strings.TrimPrefix(r.URL.Path, "/drive/files/"), "/")[0]
			for _, f := range stored {
				if f.uuid == uuid {
					require.NoError(t, json.NewEncoder(w).Encode(map[string]any{
						"uuid": f.uuid, "plainName": f.plainName, "type": wireType(f.fileType),
					}))
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req struct {
			Files []struct {
				PlainName string `json:"plainName"`
				Type      string `json:"type"`
			} `json:"files"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		var existent []map[string]any
		for _, f := range stored {
			for _, c := range req.Files {
				if c.PlainName == f.plainName && (c.Type == "" || c.Type == f.fileType) {
					existent = append(existent, map[string]any{
						"exists": true, "status": "EXISTS",
						"uuid": f.uuid, "plainName": f.plainName, "type": wireType(f.fileType),
					})
					break
				}
			}
		}
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"existentFiles": existent}))
	}))
}

func testFs(t *testing.T, server *httptest.Server) *Fs {
	t.Helper()
	f := &Fs{
		opt: Options{Encoding: encoder.EncodeInvalidUtf8},
		cfg: &config.Config{
			HTTPClient: server.Client(),
			Endpoints:  endpoints.NewConfig(server.URL),
		},
	}
	f.pacer = fs.NewPacer(context.Background(), pacer.NewDefault(pacer.MinSleep(minSleep), pacer.MaxSleep(maxSleep), pacer.DecayConstant(decayConstant)))
	return f
}

func TestSplitJoinNameExt(t *testing.T) {
	for _, test := range []struct {
		baseName string
		name     string
		ext      string
	}{
		{"foo.txt", "foo", "txt"},
		{"foo.tar.gz", "foo.tar", "gz"},
		{"README", "README", ""},
		{".bashrc", ".bashrc", ""},
		{"..hidden", ".", "hidden"},
		{"", "", ""},
	} {
		name, ext := splitNameExt(test.baseName)
		assert.Equal(t, test.name, name, test.baseName)
		assert.Equal(t, test.ext, ext, test.baseName)
		assert.Equal(t, test.baseName, joinNameExt(name, ext), test.baseName)
	}
}

func TestFindFile(t *testing.T) {
	for _, test := range []struct {
		what     string
		stored   []storedFile
		leaf     string
		wantUUID string
	}{{
		what:     "split as rclone splits it",
		stored:   []storedFile{{"uuid-1", "foo.tar", "gz"}},
		leaf:     "foo.tar.gz",
		wantUUID: "uuid-1",
	}, {
		what:     "whole name stored as plainName by another client",
		stored:   []storedFile{{"uuid-2", "foo.tar.gz", ""}},
		leaf:     "foo.tar.gz",
		wantUUID: "uuid-2",
	}, {
		what:     "extensionless name is not confused with an extended one",
		stored:   []storedFile{{"uuid-3", "README", "md"}, {"uuid-4", "README", ""}},
		leaf:     "README",
		wantUUID: "uuid-4",
	}, {
		what:     "dotfile stored the way the web client splits it",
		stored:   []storedFile{{"uuid-6", ".bashrc", ""}},
		leaf:     ".bashrc",
		wantUUID: "uuid-6",
	}, {
		what:     "dotfile stored the way older rclone versions split it",
		stored:   []storedFile{{"uuid-7", "", "bashrc"}},
		leaf:     ".bashrc",
		wantUUID: "uuid-7",
	}, {
		what:     "trailing dot kept in plainName by a rename",
		stored:   []storedFile{{"uuid-8", "trailing.", ""}},
		leaf:     "trailing.",
		wantUUID: "uuid-8",
	}, {
		what:   "missing file",
		stored: []storedFile{{"uuid-5", "other", "txt"}},
		leaf:   "foo.txt",
	}} {
		t.Run(test.what, func(t *testing.T) {
			server := existenceServer(t, test.stored)
			defer server.Close()
			file, err := testFs(t, server).findFile(context.Background(), test.leaf, "dir-uuid")
			require.NoError(t, err)
			if test.wantUUID == "" {
				assert.Nil(t, file)
				return
			}
			require.NotNil(t, file)
			assert.Equal(t, test.wantUUID, file.UUID)
		})
	}
}

func TestFindFileIgnoresStale(t *testing.T) {
	ctx := context.Background()
	server := existenceServer(t, []storedFile{{"uuid-moved", "foo", "txt"}, {"uuid-deleted", "bar", "txt"}, {"uuid-renamed", "baz", "txt"}})
	defer server.Close()
	f := testFs(t, server)

	recent.moved("uuid-moved", "other-dir-uuid", "foo.txt.bak")
	recent.deleted("uuid-deleted")
	recent.moved("uuid-renamed", "dir-uuid", "baz.txt")

	file, err := f.findFile(ctx, "foo.txt", "dir-uuid")
	require.NoError(t, err)
	assert.Nil(t, file, "moved away")

	file, err = f.findFile(ctx, "bar.txt", "dir-uuid")
	require.NoError(t, err)
	assert.Nil(t, file, "deleted")

	file, err = f.findFile(ctx, "baz.txt", "dir-uuid")
	require.NoError(t, err)
	require.NotNil(t, file, "moved here")
	assert.Equal(t, "uuid-renamed", file.UUID)
}

func TestAuthConfig(t *testing.T) {
	hasSection, get, set := fs.ConfigFileHasSection, fs.ConfigFileGet, fs.ConfigFileSet
	t.Cleanup(func() {
		fs.ConfigFileHasSection, fs.ConfigFileGet, fs.ConfigFileSet = hasSection, get, set
	})
	file := configmap.Simple{"type": "internxt"}
	fs.ConfigFileHasSection = func(name string) bool { return name == "file" }
	fs.ConfigFileGet = func(name, key string) (string, bool) {
		require.Equal(t, "file", name)
		return file.Get(key)
	}
	fs.ConfigFileSet = func(name, key, value string) error {
		require.Equal(t, "file", name)
		file.Set(key, value)
		return nil
	}
	t.Setenv("RCLONE_CONFIG_ENV_EMAIL", "audit@example.invalid")
	t.Setenv("RCLONE_CONFIG_ENV_TOKEN", `{"access_token":"initial"}`)

	env := fs.ConfigMap("internxt", nil, "env", nil)
	session := authConfig("env", env)
	email, _ := session.Get("email")
	assert.Equal(t, "audit@example.invalid", email)
	session.Set("mnemonic", "obscured")
	mnemonic, _ := session.Get("mnemonic")
	assert.Equal(t, "obscured", mnemonic)
	for _, token := range []string{"bootstrap", "renewed"} {
		require.NoError(t, oauthutil.PutToken("env", session, &oauth2.Token{AccessToken: token}, false))
		got, err := oauthutil.GetToken("env", session)
		require.NoError(t, err)
		assert.Equal(t, token, got.AccessToken)
	}
	initial, err := oauthutil.GetToken("env", env)
	require.NoError(t, err)
	assert.Equal(t, "initial", initial.AccessToken)

	persistent := authConfig("file{abcde}", fs.ConfigMap("internxt", nil, "file", nil))
	persistent.Set("mnemonic", "persisted")
	assert.Equal(t, "persisted", file["mnemonic"])
}

func TestInitTokenRenewerAndShutdown(t *testing.T) {
	t.Parallel()

	m := configmap.Simple{}
	err := oauthutil.PutToken("internxt-test", m, &oauth2.Token{
		AccessToken: "token",
		TokenType:   "Bearer",
		Expiry:      time.Now().Add(time.Hour),
	}, true)
	if err != nil {
		t.Fatalf("failed to set token in config map: %v", err)
	}

	f := &Fs{
		name: "internxt-test",
		m:    m,
		cfg:  config.NewDefaultToken("token"),
	}

	err = f.initTokenRenewer(context.Background())
	if err != nil {
		t.Fatalf("initTokenRenewer returned error: %v", err)
	}
	if f.tokenSource == nil {
		t.Fatal("expected token source to be initialized")
	}
	if f.tokenRenewer == nil {
		t.Fatal("expected token renewer to be initialized")
	}

	if err := f.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown returned error: %v", err)
	}
	if err := f.Shutdown(context.Background()); err != nil {
		t.Fatalf("second shutdown returned error: %v", err)
	}
}

func TestReAuthorizeLockedReturnsErrorWithNoCredentials(t *testing.T) {
	t.Parallel()

	f := &Fs{name: "test", m: configmap.Simple{}}
	err := f.reAuthorizeLocked(context.Background())
	if err == nil {
		t.Fatal("expected reAuthorizeLocked to return an error with no credentials")
	}
}
